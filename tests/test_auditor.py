"""Comprehensive test suite for WaveBrute Auditor, supporting modules,
plugin system, TinyPasswordModel, ethics, reporting and full CLI integration
tests using click.testing.CliRunner."""

import csv
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from wavebrute import Auditor, TinyPasswordModel, WordlistGenerator
from wavebrute.cli import main
from wavebrute.ethics import ConsentManager
from wavebrute.report import ReportBuilder
from wavebrute.utils import validate_ssid


def test_auditor_initialization():
    auditor = Auditor(simulation_mode=True, interface="wlan0")
    assert auditor.simulation_mode is True
    assert auditor.interface == "wlan0"
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert isinstance(auditor.wordlist_generator, WordlistGenerator)
    assert isinstance(auditor.report_builder, ReportBuilder)
    assert auditor.results == {}
    assert auditor.mutators == []
    assert len(auditor.audit_log) == 0


@pytest.mark.parametrize("simulation", [True, False])
def test_scan(simulation):
    auditor = Auditor(simulation_mode=simulation, interface="wlan0")
    networks = auditor.scan()
    assert len(networks) >= 3
    for net in networks:
        assert "ssid" in net
        assert "bssid" in net
        assert "signal" in net
        assert "encryption" in net


def test_simulate_attack_success():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=5000)
    assert result["success"] is True
    assert result["password"] is not None
    assert result["attempts"] > 0
    assert "time_taken" in result
    assert "Cafe_Rouge_FreeWiFi" in auditor.results


def test_simulate_attack_failure_path():
    auditor = Auditor(simulation_mode=True)
    # Use a SSID unlikely to hit the success passwords in the first 5 entries
    result = auditor.simulate_attack("RareSSIDXYZ", max_attempts=5, show_progress=False)
    assert result["success"] is False
    assert result["password"] is None
    assert result["attempts"] == 5
    assert "recommendation" in result


def test_simulate_pmkid_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_pmkid_attack("IoT-Devices", max_attempts=100)
    assert "success" in result
    assert "pmkid" in result or "recommendation" in result
    assert "IoT-Devices-pmkid" in auditor.results


def test_simulate_wps_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_wps_attack("IoT-Devices", max_attempts=100)
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert result["attempts"] == 234
    assert "recommendation" in result
    assert "IoT-Devices-wps" in auditor.results


def test_predict_passwords():
    auditor = Auditor(simulation_mode=True)
    preds = auditor.predict_passwords("CafeWiFi", num_predictions=5)
    assert isinstance(preds, list)
    assert len(preds) == 5
    assert all(isinstance(p, str) and p for p in preds)


def test_analyze_handshake():
    auditor = Auditor(simulation_mode=True)
    analysis = auditor.analyze_handshake("nonexistent.cap")
    assert analysis["success"] is True
    assert "message" in analysis
    assert "crack_time_estimate" in analysis
    assert "handshake" in auditor.results


def test_export_for_hashcat(tmp_path):
    auditor = Auditor(simulation_mode=True)
    output_path = str(tmp_path / "test_export.22000")
    path = auditor.export_for_hashcat("TestNet", output_path)
    assert path == output_path
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
    assert "TestNet" in content
    assert len(auditor.audit_log) > 0


def test_batch_audit():
    auditor = Auditor(simulation_mode=True)
    ssids = ["Net1", "Net2"]
    results = auditor.batch_audit(
        ssids,
        max_attempts=200,
        include_pmkid=True,
        include_predictions=True,
        include_wps=True,
    )
    assert len(results) == 2
    for ssid in ssids:
        assert ssid in results
        data = results[ssid]
        assert "attack" in data
        assert "pmkid" in data
        assert "predictions" in data
        assert "wps" in data
    assert "batch" in auditor.results


def test_batch_audit_no_extras():
    auditor = Auditor(simulation_mode=True)
    results = auditor.batch_audit(
        ["SingleNet"], max_attempts=100, include_pmkid=False, include_predictions=False, include_wps=False
    )
    assert len(results) == 1
    assert "attack" in results["SingleNet"]
    assert "pmkid" not in results["SingleNet"]
    assert "predictions" not in results["SingleNet"]
    assert "wps" not in results["SingleNet"]


@patch.object(ConsentManager, "require_consent", return_value=False)
def test_consent_denied(mock_require):
    auditor = Auditor(simulation_mode=False)
    result = auditor.simulate_attack("ProtectedNet")
    assert result["success"] is False
    assert result.get("reason") == "consent denied"
    result = auditor.simulate_pmkid_attack("ProtectedNet")
    assert result["success"] is False


def test_register_and_load_mutator():
    auditor = Auditor(simulation_mode=True)

    def custom_mutator(word: str):
        return [word.upper(), word + "2025"]

    auditor.register_mutator(custom_mutator)
    assert custom_mutator in auditor.mutators
    assert custom_mutator in auditor.wordlist_generator.mutators

    # Test that mutator is used in wordlist generation
    words = auditor.wordlist_generator.from_ssid("Test", size=10)
    assert any("TEST" in w or w.endswith("2025") for w in words)


def test_tiny_password_model():
    model = TinyPasswordModel()
    trained = model.train()
    assert trained is model
    preds = model.predict("LinksysWiFi", 4)
    assert len(preds) == 4
    assert all(isinstance(p, str) for p in preds)


def test_build_report_pdf(tmp_path):
    auditor = Auditor(simulation_mode=True)
    auditor.simulate_attack("Cafe_Rouge_FreeWiFi")
    auditor.simulate_pmkid_attack("IoT-Devices")
    auditor.simulate_wps_attack("IoT-Devices")
    report_path = str(tmp_path / "audit.pdf")
    path = auditor.build_report(
        title="Test Audit", output_path=report_path, format="pdf"
    )
    assert os.path.exists(path)
    assert path.endswith(".pdf")


def test_build_report_html_with_template(tmp_path):
    auditor = Auditor(simulation_mode=True)
    auditor.simulate_attack("TestNet")
    template = tmp_path / "custom.jinja2"
    template.write_text("<h1>{{ title }}</h1><p>Success: {{ results|length }}</p>")
    report_path = str(tmp_path / "report.html")
    path = auditor.build_report(
        title="Custom Test",
        output_path=report_path,
        format="html",
        template_path=str(template),
    )
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
    assert "Custom Test" in content
    assert "Success:" in content


def test_audit_log_and_export(tmp_path):
    auditor = Auditor(simulation_mode=True)
    auditor.log_audit("test_action", "TestTarget")
    auditor.log_audit("scan", "wlan0")
    assert len(auditor.audit_log) == 2
    csv_path = str(tmp_path / "audit.csv")
    exported = auditor.export_audit_log(csv_path)
    assert exported.endswith("audit.csv")
    assert os.path.exists(exported)
    with open(exported, encoding="utf-8") as f:
        reader = csv.reader(f)
        rows = list(reader)
    assert len(rows) >= 3  # header + 2 entries
    assert rows[0] == ["timestamp", "action", "details_json"]


def test_clear_results():
    auditor = Auditor(simulation_mode=True)
    auditor.simulate_attack("Net1")
    assert len(auditor.results) > 0
    auditor.clear_results()
    assert auditor.results == {}


def test_validate_ssid():
    assert validate_ssid("ValidNet") == "ValidNet"
    with pytest.raises(ValueError):
        validate_ssid("")
    with pytest.raises(ValueError):
        validate_ssid("x" * 33)


# ========================
# CLI INTEGRATION TESTS
# ========================

def test_cli_main_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "WaveBrute: Ethical WiFi auditing toolkit" in result.output
    assert "scan" in result.output
    assert "attack" in result.output
    assert "report" in result.output


def test_cli_scan_json():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "--simulation", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "scan"
    assert data["success"] is True
    assert data["simulation"] is True
    assert len(data["networks"]) == 3
    assert "Cafe_Rouge_FreeWiFi" in [n["ssid"] for n in data["networks"]]


def test_cli_scan_text():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "--simulation"])
    assert result.exit_code == 0
    assert "DETECTED NETWORKS" in result.output
    assert "Cafe_Rouge_FreeWiFi" in result.output
    assert "Simulation: True" in result.output


def test_cli_wordlist(tmp_path):
    runner = CliRunner()
    with runner.isolated_filesystem():
        result = runner.invoke(
            main,
            [
                "wordlist",
                "TestNetwork",
                "--size",
                "100",
                "--output",
                "wordlist.txt",
                "--json",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["command"] == "wordlist"
        assert data["success"] is True
        assert data["ssid"] == "TestNetwork"
        assert data["words_generated"] >= 100
        assert os.path.exists(data["output_file"])
        assert os.path.exists("wordlist.txt")


def test_cli_attack_json_success():
    runner = CliRunner()
    result = runner.invoke(
        main, ["attack", "--ssid", "Cafe_Rouge_FreeWiFi", "--json"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "attack"
    assert data["success"] is True
    assert data["simulation"] is True
    assert data["result"]["success"] is True
    assert data["result"]["password"] is not None


def test_cli_pmkid_json():
    runner = CliRunner()
    result = runner.invoke(main, ["pmkid", "--ssid", "Vulnerable-Router", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "pmkid"
    assert data["success"] is True
    assert "result" in data
    assert "pmkid" in data["result"] or "recommendation" in data["result"]


def test_cli_wps_json():
    runner = CliRunner()
    result = runner.invoke(main, ["wps", "--ssid", "IoT-Devices", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "wps"
    assert data["success"] is True
    assert data["result"]["success"] is True
    assert data["result"]["pin"] == "12345670"


def test_cli_hashcat_json(tmp_path):
    runner = CliRunner()
    with runner.isolated_filesystem():
        result = runner.invoke(
            main,
            ["hashcat", "--ssid", "TestSSID", "--output", "out.22000", "--json"],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["command"] == "hashcat"
        assert data["success"] is True
        assert os.path.exists(data["output_file"])
        with open(data["output_file"], encoding="utf-8") as f:
            assert "TestSSID" in f.read()


def test_cli_report_json(tmp_path):
    runner = CliRunner()
    with runner.isolated_filesystem():
        result = runner.invoke(
            main, ["report", "--title", "Integration Test", "--json"]
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["command"] == "report"
        assert data["success"] is True
        assert data["title"] == "Integration Test"
        assert os.path.exists(data["output_path"])


def test_cli_handshake_json(tmp_path):
    runner = CliRunner()
    cap_path = str(tmp_path / "test.cap")
    Path(cap_path).touch()
    result = runner.invoke(
        main, ["handshake", cap_path, "--simulation", "--json"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "handshake"
    assert data["success"] is True
    assert data["capfile"] == cap_path
    assert "analysis" in data
    assert "simulation" in data


def test_cli_batch_json():
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "batch",
            "NetA",
            "NetB",
            "--max-attempts",
            "100",
            "--json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "batch"
    assert data["success"] is True
    assert len(data["results"]) == 2
    assert "NetA" in data["results"]
    assert "NetB" in data["results"]
    assert "attack" in data["results"]["NetA"]


def test_cli_ethics_json():
    runner = CliRunner()
    result = runner.invoke(main, ["ethics", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "ethics"
    assert data["success"] is True
    assert len(data["checklist"]) == 4
    assert "Ethics consent logged" in data["message"]


def test_cli_text_outputs():
    runner = CliRunner()
    for cmd, expected in [
        (["scan", "--simulation"], "DETECTED NETWORKS"),
        (["attack", "--ssid", "Cafe_Rouge_FreeWiFi"], "CRACK SUCCESSFUL"),
        (["pmkid", "--ssid", "Test"], "PMKID SIMULATION"),
        (["wps"], "WPS PIN SIMULATION"),
        (["hashcat"], "HASHCAT EXPORT READY"),
        (["report"], "REPORT GENERATED SUCCESSFULLY"),
    ]:
        result = runner.invoke(main, cmd)
        assert result.exit_code == 0
        assert expected in result.output


def test_cli_error_handling_invalid_ssid():
    runner = CliRunner()
    result = runner.invoke(main, ["attack", "--ssid", "", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "attack"
    assert data["success"] is False
    assert "error" in data
    assert "Validation error" in data["error"] or "invalid" in data["error"].lower()


def test_cli_wordlist_plugin(tmp_path):
    runner = CliRunner()
    plugin_path = "examples/plugins/leet.py"
    with runner.isolated_filesystem():
        result = runner.invoke(
            main,
            [
                "wordlist",
                "TestNet",
                "--size",
                "50",
                "--plugin",
                plugin_path,
                "--json",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["success"] is True
        assert data["plugin"] == plugin_path
