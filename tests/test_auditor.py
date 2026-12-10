"""Tests for WaveBrute Auditor and CLI.

Comprehensive test suite covering simulation, ethics, reporting, plugins,
model, batch_audit, WPS, handshake, and the new --json CLI output.
All tests run in safe simulation mode.
"""

import json
import os
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from wavebrute.auditor import Auditor
from wavebrute.cli import main
from wavebrute.ethics import ConsentManager
from wavebrute.utils import TinyPasswordModel
from wavebrute.wordlist import WordlistGenerator


@pytest.fixture
def auditor():
    return Auditor(simulation_mode=True, interface="wlan0")


@pytest.fixture
def runner():
    return CliRunner()


def test_auditor_initialization(auditor):
    assert auditor.simulation_mode is True
    assert auditor.interface == "wlan0"
    assert isinstance(auditor.wordlist_generator, WordlistGenerator)
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert len(auditor.results) == 0
    assert len(auditor.mutators) == 0


def test_scan_simulation(auditor):
    networks = auditor.scan()
    assert len(networks) == 3
    assert networks[0]["ssid"] == "Cafe_Rouge_FreeWiFi"
    assert networks[0]["encryption"] == "WPA2"
    assert isinstance(networks[0]["signal"], int)


def test_simulate_attack(auditor):
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=500)
    assert "success" in result
    if result["success"]:
        assert result["password"] is not None
        assert result["attempts"] > 0
    else:
        assert result["recommendation"] is not None


def test_simulate_pmkid_attack(auditor):
    result = auditor.simulate_pmkid_attack("IoT-Devices")
    assert "success" in result
    assert "pmkid" in result or "recommendation" in result


def test_simulate_wps_attack(auditor):
    result = auditor.simulate_wps_attack("IoT-Devices", max_attempts=100)
    assert "success" in result
    if result["success"]:
        assert "pin" in result
        assert result["recommendation"] is not None


def test_predict_passwords(auditor):
    preds = auditor.predict_passwords("Linksys-5G", num_predictions=4)
    assert isinstance(preds, list)
    assert len(preds) == 4
    for p in preds:
        assert isinstance(p, str)


def test_analyze_handshake(auditor):
    analysis = auditor.analyze_handshake("demo.cap")
    assert "message" in analysis
    assert "crack_time_estimate" in analysis


def test_export_for_hashcat(auditor, tmp_path):
    out_path = tmp_path / "test.22000"
    path = auditor.export_for_hashcat("TestNet", str(out_path))
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
        assert "PMKID" in content or "TestNet" in content


def test_batch_audit(auditor):
    results = auditor.batch_audit(
        ["Net1", "Net2"],
        max_attempts=200,
        include_pmkid=True,
        include_predictions=True,
    )
    assert isinstance(results, dict)
    assert len(results) == 2
    assert "Net1" in results
    assert "attack" in results["Net1"]
    assert "pmkid" in results["Net1"]
    assert "predictions" in results["Net1"]
    assert "wps" in results["Net1"]


def test_register_and_load_mutator(auditor):
    def test_mutator(w: str):
        return [w + "123", w.upper()]

    auditor.register_mutator(test_mutator)
    assert test_mutator in auditor.mutators
    auditor.load_mutator_plugin("examples/plugins/leet.py")
    assert len(auditor.mutators) >= 2


def test_tiny_model():
    model = TinyPasswordModel().train()
    preds = model.predict("CafeWiFi", 3)
    assert len(preds) == 3
    assert any("cafe" in p.lower() for p in preds)


def test_consent_manager_simulation():
    cm = ConsentManager()
    with patch("builtins.print"):
        assert cm.require_consent("simulated test action") is True
        assert cm.require_consent("live scan") is True  # after first consent
    log = cm.get_audit_log()
    assert len(log) > 0


def test_audit_log_export(auditor, tmp_path):
    auditor.log_audit("test_action", "TestNet")
    csv_path = tmp_path / "audit.csv"
    exported = auditor.export_audit_log(str(csv_path))
    assert os.path.exists(exported)
    with open(exported, encoding="utf-8") as f:
        content = f.read()
        assert "test_action" in content


def test_cli_scan(runner):
    result = runner.invoke(main, ["scan", "--simulation"])
    assert result.exit_code == 0
    assert "DETECTED NETWORKS" in result.output
    assert "Cafe_Rouge_FreeWiFi" in result.output


def test_cli_scan_json(runner):
    result = runner.invoke(main, ["scan", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "scan"
    assert data["success"] is True
    assert "networks" in data
    assert isinstance(data["networks"], list)
    assert data["simulation"] is True
    assert "count" in data


def test_cli_wordlist_json(runner, tmp_path):
    out_file = str(tmp_path / "test.txt")
    result = runner.invoke(main, ["wordlist", "TestNet", "--output", out_file, "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "wordlist"
    assert data["success"] is True
    assert data["ssid"] == "TestNet"
    assert data["words_generated"] > 0
    assert data["output_file"] == out_file


def test_cli_attack_json(runner):
    result = runner.invoke(main, ["attack", "--ssid", "TestNet", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "attack"
    assert "success" in data
    assert data["ssid"] == "TestNet"
    assert "result" in data


def test_cli_pmkid_json(runner):
    result = runner.invoke(main, ["pmkid", "--ssid", "TestNet", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "pmkid"
    assert "result" in data


def test_cli_wps_json(runner):
    result = runner.invoke(main, ["wps", "--ssid", "TestNet", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "wps"
    assert "result" in data


def test_cli_hashcat_json(runner, tmp_path):
    out_file = str(tmp_path / "test.22000")
    result = runner.invoke(main, ["hashcat", "--output", out_file, "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "hashcat"
    assert data["success"] is True
    assert data["output_file"] == out_file


def test_cli_report_json(runner):
    result = runner.invoke(main, ["report", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "report"
    assert data["success"] is True
    assert "output_path" in data


def test_cli_handshake_json(runner):
    result = runner.invoke(main, ["handshake", "demo.cap", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "handshake"
    assert data["success"] is True
    assert "analysis" in data
    assert "capfile" in data


def test_cli_batch_json(runner):
    result = runner.invoke(main, ["batch", "Net1", "Net2", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "batch"
    assert data["success"] is True
    assert "results" in data
    assert "ssids" in data


def test_cli_ethics_json(runner):
    result = runner.invoke(main, ["ethics", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "ethics"
    assert data["success"] is True
    assert "checklist" in data
    assert len(data["checklist"]) == 4


def test_cli_json_error_handling(runner):
    # Test non-existent command fallback via help
    result = runner.invoke(main, ["unknown", "--json"])
    assert result.exit_code != 0
