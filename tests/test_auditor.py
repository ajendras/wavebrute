import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from wavebrute import (
    Auditor,
    ConsentManager,
    TinyPasswordModel,
    WordlistGenerator,
)
from wavebrute.cli import main


@pytest.fixture
def auditor():
    return Auditor(simulation_mode=True)


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def temp_dir(tmp_path):
    return tmp_path


def test_auditor_initialization(auditor):
    assert auditor.simulation_mode is True
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert isinstance(auditor.wordlist_generator, WordlistGenerator)
    assert isinstance(auditor.report_builder, object)
    assert auditor.results == {}
    assert auditor.mutators == []


def test_simulate_scan(auditor):
    networks = auditor.scan()
    assert len(networks) == 3
    assert networks[0]["ssid"] == "Cafe_Rouge_FreeWiFi"
    assert networks[0]["encryption"] == "WPA2"
    assert "bssid" in networks[0]


def test_simulate_attack(auditor):
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=5000)
    assert result["success"] is True
    assert result["password"] in ("password", "admin123", "letmein")
    assert result["attempts"] > 0
    assert "time_taken" in result
    assert "Cafe_Rouge_FreeWiFi" in auditor.results


def test_simulate_pmkid_attack(auditor):
    result = auditor.simulate_pmkid_attack("IoT-Devices")
    assert result["success"] is True
    assert result["password"] == "admin123"
    assert "pmkid" in result
    assert f"IoT-Devices-pmkid" in auditor.results


def test_simulate_wps_attack(auditor):
    result = auditor.simulate_wps_attack("IoT-Devices")
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert result["attempts"] == 234
    assert "Disable WPS immediately. It is insecure." in result["recommendation"]
    assert f"IoT-Devices-wps" in auditor.results


def test_predict_passwords(auditor):
    preds = auditor.predict_passwords("Linksys-5G", num_predictions=4)
    assert len(preds) == 4
    assert all(isinstance(p, str) for p in preds)


def test_batch_audit(auditor):
    results = auditor.batch_audit(
        ssids=["Cafe_Rouge_FreeWiFi", "IoT-Devices"],
        max_attempts=1000,
        include_pmkid=True,
        include_predictions=True,
        include_wps=True,
    )
    assert len(results) == 2
    assert "Cafe_Rouge_FreeWiFi" in results
    assert "attack" in results["Cafe_Rouge_FreeWiFi"]
    assert "pmkid" in results["Cafe_Rouge_FreeWiFi"]
    assert "predictions" in results["Cafe_Rouge_FreeWiFi"]
    assert "wps" in results["Cafe_Rouge_FreeWiFi"]
    assert "batch" in auditor.results


def test_analyze_handshake(auditor):
    analysis = auditor.analyze_handshake("demo.cap")
    assert isinstance(analysis, dict)
    assert "crack_time_estimate" in analysis or "message" in analysis
    assert "handshake" in auditor.results


def test_analyze_handshake_with_export(auditor, temp_dir):
    """Test the fixed behavior: export_hashcat=True uses parsed SSID
    instead of raw cap_file path (prevents strict SSID validation
    errors on paths with / or other chars).
    """
    cap_path = temp_dir / "test-handshake.cap"
    cap_path.write_text("fake capture data")
    analysis = auditor.analyze_handshake(str(cap_path), export_hashcat=True)
    assert isinstance(analysis, dict)
    assert "handshake" in auditor.results
    # No ValueError was raised from sanitize_ssid on the filename


def test_register_and_plugin_mutator(auditor, temp_dir):
    def custom_mutator(word: str):
        return [word + "!", word[::-1]]

    auditor.register_mutator(custom_mutator)
    assert len(auditor.mutators) >= 1
    # test plugin loading (uses real sample)
    plugin = "examples/plugins/leet.py"
    if os.path.exists(plugin):
        auditor.load_mutator_plugin(plugin)
        words = auditor.wordlist_generator.from_ssid("TestNet", size=100)
        assert len(words) > 20
        # leet substitutions should appear
        assert any("t3st" in w.lower() or "@" in w for w in words)


def test_tiny_model_directly():
    model = TinyPasswordModel().train()
    preds = model.predict("CafeWiFi", 3)
    assert len(preds) == 3
    assert all(isinstance(p, str) for p in preds)


def test_consent_simulation_mode(auditor):
    with patch.object(ConsentManager, "show_checklist") as mock_check:
        auditor.consent_manager = ConsentManager()
        result = auditor.simulate_attack("TestNet")
        assert result["success"] is True
        mock_check.assert_not_called()


def test_export_for_hashcat(auditor, temp_dir):
    out_path = str(temp_dir / "test.22000")
    path = auditor.export_for_hashcat("TestNet", out_path)
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
    assert "TestNet" in content


def test_build_report(auditor, temp_dir):
    auditor.simulate_attack("Cafe_Rouge_FreeWiFi")
    auditor.simulate_pmkid_attack("IoT-Devices")
    report_path = auditor.build_report(
        title="Test Audit",
        output_path=str(temp_dir / "test_report.pdf"),
    )
    assert os.path.exists(report_path)


def test_custom_jinja_template(auditor, temp_dir):
    template_path = temp_dir / "custom.jinja2"
    template_path.write_text(
        "Audit Report: {{ title }}\n"
        "Networks: {{ results|length }}\n"
        "Date: {{ date }}"
    )
    auditor.simulate_attack("TestNet")
    report_path = auditor.build_report(
        title="Custom Template Test",
        format="html",
        template_path=str(template_path),
        output_path=str(temp_dir / "custom.html"),
    )
    assert os.path.exists(report_path)
    with open(report_path, encoding="utf-8") as f:
        content = f.read()
    assert "Custom Template Test" in content


def test_cli_scan_json(runner):
    result = runner.invoke(main, ["scan", "--simulation", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "scan"
    assert data["success"] is True
    assert "networks" in data
    assert data["simulation"] is True


def test_cli_wordlist_json(runner, temp_dir):
    out = str(temp_dir / "wl.txt")
    result = runner.invoke(
        main, ["wordlist", "TestNet", "--size", "100", "--output", out, "--json"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "wordlist"
    assert data["success"] is True
    assert data["words_generated"] > 0
    assert os.path.exists(out)


def test_cli_attack_json(runner):
    result = runner.invoke(main, ["attack", "--ssid", "TestNet", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "attack"
    assert "result" in data
    assert data["simulation"] is True


def test_cli_handshake_json(runner):
    result = runner.invoke(
        main, ["handshake", "demo.cap", "--export-hashcat", "--json", "--simulation"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "handshake"
    assert data["success"] is True
    assert "analysis" in data
    assert data["simulation"] is True


def test_cli_batch_json(runner):
    result = runner.invoke(main, ["batch", "Net1", "Net2", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "batch"
    assert data["success"] is True
    assert len(data["results"]) == 2


def test_cli_invalid_ssid_error(runner):
    result = runner.invoke(main, ["wordlist", "", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "wordlist"
    assert data["success"] is False
    assert "error" in data


def test_ethics_cli_json(runner):
    result = runner.invoke(main, ["ethics", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "ethics"
    assert data["success"] is True
    assert "checklist" in data
