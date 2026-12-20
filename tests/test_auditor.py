"""Comprehensive tests for WaveBrute Auditor and related components.

Covers all major features including simulations, plugins, batch auditing,
CLI integration, report templates, ethics, model, handshake analysis,
and audit logging. All tests run in safe simulation mode.
"""

from __future__ import annotations

import csv
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from wavebrute import (
    Auditor,
    ConsentManager,
    TinyPasswordModel,
    __version__,
)
from wavebrute.cli import main


def test_version() -> None:
    """Test package version is correct."""
    assert __version__ == "0.1.0"


def test_auditor_initialization() -> None:
    """Test Auditor can be instantiated with default simulation mode."""
    auditor = Auditor(simulation_mode=True, interface="wlan0")
    assert auditor.simulation_mode is True
    assert auditor.interface == "wlan0"
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert len(auditor.results) == 0
    assert len(auditor.mutators) == 0


def test_simulate_attack_deterministic_success() -> None:
    """Test simulate_attack returns deterministic success for known weak passwords."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        result = auditor.simulate_attack("TestNet", max_attempts=5000)
    assert result["success"] is True
    assert result["password"] in ("password", "admin123", "testnet123", "letmein")
    assert "attempts" in result
    assert result.get("time_taken", 0) > 0


def test_simulate_pmkid_attack() -> None:
    """Test PMKID simulation (new feature)."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        result = auditor.simulate_pmkid_attack("IoT-Devices", max_attempts=100)
    assert "success" in result
    if result["success"]:
        assert result.get("password") == "admin123"
        assert "pmkid" in result
    else:
        assert "recommendation" in result


def test_simulate_wps_attack() -> None:
    """Test WPS PIN simulation (deterministic PIN recovery)."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        result = auditor.simulate_wps_attack("IoT-Devices", max_attempts=100)
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert result["attempts"] == 234
    assert "Disable WPS" in result["recommendation"]


def test_predict_passwords() -> None:
    """Test TinyPasswordModel integration via predict_passwords."""
    auditor = Auditor(simulation_mode=True)
    preds = auditor.predict_passwords("CafeWiFi", num_predictions=3)
    assert isinstance(preds, list)
    assert 1 <= len(preds) <= 3
    assert all(isinstance(p, str) for p in preds)


def test_analyze_handshake_simulation_fallback() -> None:
    """Test handshake analysis falls back to simulation for missing files."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        analysis = auditor.analyze_handshake("nonexistent.cap")
    assert "message" in analysis
    assert "crack_time_estimate" in analysis
    assert "ssid" in analysis


def test_export_for_hashcat() -> None:
    """Test hashcat .22000 export creates valid file."""
    auditor = Auditor(simulation_mode=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = os.path.join(tmpdir, "test.22000")
        path = auditor.export_for_hashcat("TestNet", output_path=out_path)
        assert os.path.exists(path)
        with open(path, encoding="utf-8") as f:
            content = f.read()
        assert "TestNet" in content


def test_build_report_pdf() -> None:
    """Test PDF report generation."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        auditor.simulate_attack("TestSSID")
    with tempfile.TemporaryDirectory() as tmpdir:
        path = os.path.join(tmpdir, "report.pdf")
        output = auditor.build_report(
            title="Test Report", format="pdf", output_path=path
        )
        assert os.path.exists(output)


def test_build_report_with_custom_template(tmp_path: Path) -> None:
    """Test configurable Jinja2 templates for HTML/Markdown reports."""
    template_content = (
        "<html><body><h1>{{ title }}</h1>"
        "<p>Date: {{ date }}</p><p>Summary: {{ summary }}</p></body></html>"
    )
    template_file = tmp_path / "custom.jinja2"
    template_file.write_text(template_content, encoding="utf-8")

    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        auditor.simulate_attack("TestNet")
    output_path = tmp_path / "custom.html"
    result = auditor.build_report(
        title="Custom Test Report",
        format="html",
        template_path=str(template_file),
        output_path=str(output_path),
    )
    assert os.path.exists(result)
    with open(result, encoding="utf-8") as f:
        content = f.read()
    assert "Custom Test Report" in content
    assert "Summary:" in content


def test_batch_audit() -> None:
    """Test batch_audit with all optional components enabled."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        results = auditor.batch_audit(
            ["Net1", "Net2"],
            max_attempts=100,
            include_pmkid=True,
            include_predictions=True,
            include_wps=True,
        )
    assert len(results) == 2
    for data in results.values():  # fixed: use .values() (only values needed)
        assert "attack" in data
        assert "pmkid" in data
        assert "predictions" in data
        assert "wps" in data
        assert data["attack"]["success"] is True
        assert data["wps"]["success"] is True


def test_batch_audit_no_optional_components() -> None:
    """Test batch_audit parameter combinations (selective components)."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        results = auditor.batch_audit(
            ["Net1"],
            max_attempts=50,
            include_pmkid=False,
            include_predictions=False,
            include_wps=False,
        )
    assert len(results) == 1
    data = next(iter(results.values()))
    assert "attack" in data
    assert "pmkid" not in data
    assert "predictions" not in data
    assert "wps" not in data


def test_consent_manager_simulation_auto_approve() -> None:
    """Test ConsentManager auto-grants consent in simulation mode."""
    cm = ConsentManager()
    assert cm.require_consent("simulated test action", simulation=True) is True


def test_plugin_system_custom_mutator_and_file() -> None:
    """Test plugin system: register_mutator and load_mutator_plugin."""
    auditor = Auditor(simulation_mode=True)

    def test_mutator(word: str) -> list[str]:
        return [word + "!", word.upper() + "2025"]

    auditor.register_mutator(test_mutator)
    assert any(m is test_mutator for m in auditor.mutators)

    plugin_path = "examples/plugins/leet.py"
    if os.path.exists(plugin_path):
        auditor.load_mutator_plugin(plugin_path)
        assert len(auditor.mutators) >= 2


def test_tiny_password_model() -> None:
    """Test bundled TinyPasswordModel training and prediction."""
    model = TinyPasswordModel()
    model.train()
    preds = model.predict("TestWiFi", 5)
    assert isinstance(preds, list)
    assert len(preds) > 0
    assert all(isinstance(p, str) for p in preds)


def test_wordlist_generation_with_mutators() -> None:
    """Test WordlistGenerator with registered mutators."""
    auditor = Auditor(simulation_mode=True)

    def mutator(w: str) -> list[str]:
        return [w + "2024", w[::-1]]

    auditor.register_mutator(mutator)
    words = auditor.wordlist_generator.from_ssid("TestNet", size=20)
    assert len(words) >= 10
    assert any("2024" in w or w.endswith("teN") for w in words)


def test_cli_commands_json_output() -> None:
    """Integration test: all CLI commands support --json output."""
    runner = CliRunner()
    commands = [
        ["scan", "--json", "--simulation"],
        ["wordlist", "TestNet", "--json"],
        ["attack", "--ssid", "TestNet", "--json"],
        ["pmkid", "--ssid", "TestNet", "--json"],
        ["wps", "--ssid", "TestNet", "--json"],
        ["hashcat", "--json"],
        ["report", "--json"],
        ["handshake", "fake.cap", "--json"],
        ["batch", "Net1", "Net2", "--json"],
        ["ethics", "--json"],
    ]
    for cmd in commands:
        result = runner.invoke(main, cmd)
        assert result.exit_code == 0, f"Failed command: {cmd}"
        data = json.loads(result.output)
        assert data["command"] in {
            "scan",
            "wordlist",
            "attack",
            "pmkid",
            "wps",
            "hashcat",
            "report",
            "handshake",
            "batch",
            "ethics",
        }
        assert data["success"] is True


def test_handshake_cli_with_export() -> None:
    """Test dedicated handshake CLI command with hashcat export."""
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmp:
        result = runner.invoke(
            main,
            [
                "handshake",
                "fake.cap",
                "--export-hashcat",
                "--output",
                f"{tmp}/test.22000",
                "--json",
                "--simulation",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["command"] == "handshake"
        assert data["simulation"] is True
        assert data.get("hashcat_file") is not None


def test_invalid_ssid_raises_valueerror() -> None:
    """Test strict SSID validation raises clear error."""
    auditor = Auditor(simulation_mode=True)
    with pytest.raises(ValueError, match="SSID"):
        auditor.simulate_attack("invalid\x00ssid!")


def test_audit_log_export() -> None:
    """Test ConsentManager audit log CSV export and parsing."""
    auditor = Auditor(simulation_mode=True)
    with patch.object(auditor.consent_manager, "require_consent", return_value=True):
        auditor.scan()
        auditor.simulate_attack("DemoNet")
    log_path = auditor.export_audit_log("test_audit_log.csv")
    assert os.path.exists(log_path)
    with open(log_path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) >= 2
    assert any(row["action"] == "simulate_attack" for row in rows)
    os.unlink(log_path)
