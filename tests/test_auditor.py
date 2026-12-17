import json
import os
from unittest.mock import MagicMock, mock_open, patch

import pytest
from click.testing import CliRunner

from wavebrute import (
    Auditor,
    ConsentManager,
    TinyPasswordModel,
    WordlistGenerator,
    load_mutator_plugin,
    register_mutator,
)
from wavebrute.cli import main
from wavebrute.report import ReportBuilder


@pytest.fixture
def auditor():
    return Auditor(simulation_mode=True)


@pytest.fixture
def mock_consent():
    with patch.object(ConsentManager, "require_consent", return_value=True):
        yield


def test_auditor_initialization():
    auditor = Auditor(simulation_mode=False, interface="wlan1")
    assert auditor.simulation_mode is False
    assert auditor.interface == "wlan1"
    assert isinstance(auditor.wordlist_generator, WordlistGenerator)
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert isinstance(auditor.report_builder, ReportBuilder)
    assert len(auditor.results) == 0


def test_simulate_attack_success(auditor, mock_consent):
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=500)
    assert result["success"] is True
    assert result["password"] == "admin123"
    assert result["attempts"] > 0
    assert "Cafe_Rouge_FreeWiFi" in auditor.results


def test_simulate_attack_no_consent():
    auditor = Auditor(simulation_mode=True)
    with patch.object(
        ConsentManager, "require_consent", return_value=False
    ) as mock_consent:
        result = auditor.simulate_attack("TestNet")
        assert result["success"] is False
        assert result["reason"] == "consent denied"
        mock_consent.assert_called_once()


def test_simulate_pmkid_attack(auditor, mock_consent):
    result = auditor.simulate_pmkid_attack("IoT-Devices")
    assert result["success"] is True
    assert "pmkid" in result
    assert result.get("password") == "admin123"
    assert "IoT-Devices-pmkid" in auditor.results


def test_simulate_wps_attack(auditor, mock_consent):
    result = auditor.simulate_wps_attack("IoT-Devices")
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert result["attempts"] == 234
    assert "Disable WPS immediately. It is insecure." in result["recommendation"]
    assert "IoT-Devices-wps" in auditor.results


def test_predict_passwords(auditor, mock_consent):
    preds = auditor.predict_passwords("Linksys-5G", num_predictions=3)
    assert isinstance(preds, list)
    assert len(preds) > 0
    assert any("linksys" in p.lower() for p in preds)


def test_analyze_handshake(auditor, mock_consent, tmp_path):
    cap_file = tmp_path / "test.cap"
    cap_file.write_text("fake capture")
    analysis = auditor.analyze_handshake(str(cap_file))
    assert "ssid" in analysis
    assert "crack_time_estimate" in analysis
    assert "handshake" in auditor.results


def test_export_for_hashcat(auditor, mock_consent, tmp_path):
    out_path = str(tmp_path / "test.22000")
    path = auditor.export_for_hashcat("Cafe_Rouge_FreeWiFi", output_path=out_path)
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
    assert "Cafe_Rouge_FreeWiFi" in content


def test_build_report_pdf(auditor, mock_consent, tmp_path):
    auditor.simulate_attack("TestNet")
    report_path = str(tmp_path / "report.pdf")
    path = auditor.build_report(
        title="Test Audit", output_path=report_path, format="pdf"
    )
    assert os.path.exists(path)


def test_build_report_html_with_template(auditor, mock_consent, tmp_path):
    template = tmp_path / "custom.jinja2"
    template.write_text(
        "<h1>{{ title }}</h1><p>Networks: {{ results|length }}</p>"
    )
    auditor.simulate_attack("TestNet")
    path = auditor.build_report(
        title="Custom Report",
        format="html",
        template_path=str(template),
        output_path=str(tmp_path / "report.html"),
    )
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
    assert "Custom Report" in content


def test_batch_audit(auditor, mock_consent):
    results = auditor.batch_audit(
        ["Net1", "Net2"],
        max_attempts=100,
        include_pmkid=True,
        include_predictions=True,
        include_wps=True,
    )
    assert len(results) == 2
    assert "Net1" in results
    assert "attack" in results["Net1"]
    assert "pmkid" in results["Net1"]
    assert "predictions" in results["Net1"]
    assert "wps" in results["Net1"]
    assert "batch" in auditor.results


def test_wordlist_generator():
    gen = WordlistGenerator()
    words = gen.from_ssid("MyCafeWiFi", size=100)
    assert len(words) >= 20
    assert "MyCafeWiFi" in words
    assert any("myc" in w.lower() for w in words)


def test_register_and_load_mutator_plugin(tmp_path):
    gen = WordlistGenerator()

    # custom mutator
    def custom_mutator(word: str):
        return [word + "2025", word.upper()]

    gen.register_mutator(custom_mutator)
    assert len(gen.mutators) == 1

    # plugin file
    plugin = tmp_path / "test_plugin.py"
    plugin.write_text(
        """def leet(word):
    return [word.replace('a', '@'), word.replace('e', '3')]
def register(reg_func):
    reg_func(leet)
"""
    )
    gen.load_mutator_plugin(str(plugin))
    assert len(gen.mutators) >= 2


def test_tiny_model():
    model = TinyPasswordModel().train()
    preds = model.predict("IoT-Devices", 5)
    assert isinstance(preds, list)
    assert len(preds) == 5


def test_consent_manager_simulation():
    cm = ConsentManager()
    assert cm.require_consent("simulate attack on Test", simulation=True) is True
    assert cm.require_consent("batch audit") is True


def test_cli_commands_json_output():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "--json", "--simulation"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "scan"
    assert data["success"] is True
    assert "simulation" in data

    result = runner.invoke(main, ["attack", "--ssid", "TestNet", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "attack"
    assert "result" in data


def test_cli_handshake_command():
    runner = CliRunner()
    with patch("wavebrute.auditor.Auditor.analyze_handshake") as mock_analyze:
        mock_analyze.return_value = {
            "ssid": "TestNet",
            "message": "Handshake analyzed",
            "crack_time_estimate": "2 hours",
        }
        result = runner.invoke(
            main, ["handshake", "demo.cap", "--json", "--simulation"]
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["command"] == "handshake"
        assert data["simulation"] is True


def test_validation_errors():
    auditor = Auditor(simulation_mode=True)
    with pytest.raises(ValueError):
        auditor._sanitize_ssid("")  # empty SSID
    with pytest.raises(ValueError):
        auditor._sanitize_ssid("x" * 33)  # too long
