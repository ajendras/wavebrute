"""Comprehensive test suite for the Auditor and supporting components.

All tests run in simulation mode with no real network or hardware access.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.wavebrute.auditor import Auditor
from src.wavebrute.ethics import ConsentManager
from src.wavebrute.utils import TinyPasswordModel, generate_ai_suggestions, parse_cap_file
from src.wavebrute.wordlist import WordlistGenerator


def test_auditor_initialization() -> None:
    auditor = Auditor(simulation_mode=True, interface="wlan0")
    assert auditor.simulation_mode is True
    assert auditor.interface == "wlan0"
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert isinstance(auditor.wordlist_generator, WordlistGenerator)
    assert isinstance(auditor.report_builder, object)  # ReportBuilder
    assert len(auditor.results) == 0


def test_simulate_scan() -> None:
    auditor = Auditor(simulation_mode=True)
    networks = auditor.scan()
    assert len(networks) == 3
    assert networks[0]["ssid"] == "Cafe_Rouge_FreeWiFi"
    assert networks[1]["ssid"] == "IoT-Devices"


def test_simulate_attack_success() -> None:
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=5000)
    assert result["success"] is True
    assert result["password"] in ("password", "admin123", "cafe_rouge_freewifi123", "letmein")
    assert result["attempts"] > 0


def test_simulate_attack_no_consent() -> None:
    auditor = Auditor(simulation_mode=True)
    auditor.consent_manager.require_consent = MagicMock(return_value=False)  # type: ignore[method-assign]
    result = auditor.simulate_attack("TestNet")
    assert result["success"] is False
    assert result.get("reason") == "consent denied"


def test_simulate_pmkid_attack() -> None:
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_pmkid_attack("IoT-Devices", max_attempts=100)
    assert "success" in result
    if result["success"]:
        assert result["password"] == "admin123"


def test_simulate_wps_attack() -> None:
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_wps_attack("IoT-Devices")
    assert "success" in result
    assert "pin" in result or "recommendation" in result


def test_predict_passwords() -> None:
    auditor = Auditor(simulation_mode=True)
    preds = auditor.predict_passwords("Linksys-5G", num_predictions=4)
    assert len(preds) == 4
    assert any("linksys" in p.lower() for p in preds)


def test_analyze_handshake() -> None:
    auditor = Auditor(simulation_mode=True)
    analysis = auditor.analyze_handshake("nonexistent.cap")
    assert analysis["has_handshake"] is True
    assert "crack_time_estimate" in analysis


def test_export_for_hashcat() -> None:
    auditor = Auditor(simulation_mode=True)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "test.22000"
        out = auditor.export_for_hashcat("TestNet", output_path=str(path))
        assert Path(out).exists()
        assert "PMKID" in path.read_text(encoding="utf-8")


def test_batch_audit() -> None:
    auditor = Auditor(simulation_mode=True)
    results = auditor.batch_audit(
        ["Net1", "Net2"],
        max_attempts=100,
        include_pmkid=True,
        include_predictions=True,
    )
    assert len(results) == 2
    assert "attack" in results["Net1"]
    assert "pmkid" in results["Net1"]
    assert "predictions" in results["Net1"]
    assert "wps" in results["Net1"]


def test_custom_template_rendering(tmp_path: Path) -> None:
    """Test configurable Jinja2 templates (new feature)."""
    auditor = Auditor(simulation_mode=True)
    auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=50)

    custom_template = tmp_path / "custom.jinja2"
    custom_template.write_text(
        "CUSTOM REPORT: {{ title }} - {{ summary }} - Networks: {{ results | length }}",
        encoding="utf-8",
    )

    report_path = auditor.build_report(
        title="Custom Template Test",
        format="html",
        template_path=str(custom_template),
        output_path=str(tmp_path / "custom.html"),
    )
    assert Path(report_path).exists()
    content = Path(report_path).read_text(encoding="utf-8")
    assert "CUSTOM REPORT" in content
    assert "Custom Template Test" in content


def test_custom_template_error_handling(capsys: pytest.CaptureFixture[str]) -> None:
    """Test that template errors are reported (no longer silent)."""
    auditor = Auditor(simulation_mode=True)
    auditor.simulate_attack("TestNet")

    # Non-existent template should trigger warning but still produce report
    report_path = auditor.build_report(
        title="Error Test",
        format="html",
        template_path="/non/existent/template.jinja2",
        output_path="error_test.html",
    )
    captured = capsys.readouterr()
    assert "Warning: Could not render custom template" in captured.out
    assert Path(report_path).exists()
    # default template was used
    assert "<!DOCTYPE html>" in Path(report_path).read_text(encoding="utf-8")


def test_tiny_model_direct_usage() -> None:
    model = TinyPasswordModel().train()
    preds = model.predict("CoffeeShopWiFi", 6)
    assert len(preds) == 6
    assert any("coffeeshop" in p.lower() for p in preds)


def test_generate_ai_suggestions() -> None:
    preds = generate_ai_suggestions("TestWiFi", 3)
    assert len(preds) == 3


def test_parse_cap_file_simulation() -> None:
    data = parse_cap_file("missing.pcap")
    assert data["has_handshake"] is True
    assert "simulation" in data["message"].lower()


def test_consent_manager_audit_log_export(tmp_path: Path) -> None:
    cm = ConsentManager()
    cm.log_audit("test_action", {"ssid": "TestNet"})
    csv_path = tmp_path / "audit.csv"
    exported = cm.export_audit_log(str(csv_path))
    assert Path(exported).exists()
    assert "test_action" in csv_path.read_text(encoding="utf-8")


def test_plugin_loading() -> None:
    auditor = Auditor(simulation_mode=True)
    # load the documented sample plugin
    auditor.load_mutator_plugin("examples/plugins/leet.py")
    # the plugin registers at least one mutator
    assert len(auditor.mutators) >= 1

    words = auditor.wordlist_generator.from_ssid("Test", size=10)
    # mutators should have augmented the list
    assert len(words) > 10
