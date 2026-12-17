import json
import os
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from wavebrute import (
    Auditor,
    ConsentManager,
    ReportBuilder,
    TinyPasswordModel,
    WordlistGenerator,
    __version__,
    register_mutator,
)
from wavebrute.cli import main


@pytest.fixture
def auditor():
    a = Auditor(simulation_mode=True)
    a.clear_results()
    return a


def test_version():
    assert __version__ == "0.1.0"


def test_auditor_init(auditor):
    assert auditor.simulation_mode is True
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert isinstance(auditor.wordlist_generator, WordlistGenerator)
    assert isinstance(auditor.report_builder, ReportBuilder)


def test_simulate_attack_deterministic(auditor):
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=5000)
    assert result["success"] is True
    assert result["password"] is not None
    assert result["attempts"] > 0


def test_simulate_pmkid_attack(auditor):
    result = auditor.simulate_pmkid_attack("IoT-Devices")
    assert "success" in result
    assert isinstance(result.get("success"), bool)


def test_simulate_wps_attack(auditor):
    result = auditor.simulate_wps_attack("IoT-Devices")
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert "recommendation" in result


def test_predict_passwords(auditor):
    preds = auditor.predict_passwords("Linksys-5G", num_predictions=5)
    assert isinstance(preds, list)
    assert 1 <= len(preds) <= 5
    assert all(isinstance(p, str) for p in preds)


def test_plugin_system(auditor):
    def custom_mutator(word: str):
        return [word + "2025", word[::-1]]

    auditor.register_mutator(custom_mutator)
    assert custom_mutator in auditor.mutators

    words = auditor.wordlist_generator.from_ssid("TestNet", size=10)
    assert isinstance(words, list)
    assert len(words) > 0


def test_load_mutator_plugin(auditor):
    auditor.load_mutator_plugin("examples/plugins/leet.py")
    assert len(auditor.mutators) > 0


def test_batch_audit(auditor):
    ssids = ["Net1", "Net2"]
    results = auditor.batch_audit(
        ssids,
        max_attempts=100,
        include_pmkid=True,
        include_predictions=True,
        include_wps=True,
    )
    assert isinstance(results, dict)
    assert len(results) == 2
    for ssid in ssids:
        assert ssid in results
        assert "attack" in results[ssid]
        assert "pmkid" in results[ssid]
        assert "predictions" in results[ssid]
        assert "wps" in results[ssid]


def test_analyze_handshake(auditor, tmp_path):
    fake_cap = tmp_path / "fake.cap"
    fake_cap.write_text("fake capture data")
    analysis = auditor.analyze_handshake(str(fake_cap), export_hashcat=False)
    assert isinstance(analysis, dict)
    assert "message" in analysis or "crack_time_estimate" in analysis


def test_export_for_hashcat(auditor, tmp_path):
    out_path = str(tmp_path / "test.22000")
    path = auditor.export_for_hashcat("TestNet", out_path)
    assert path == out_path
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
        assert "TestNet" in content


def test_build_report_pdf(auditor, tmp_path):
    auditor.simulate_attack("TestSSID")
    report_path = str(tmp_path / "test_report.pdf")
    path = auditor.build_report(
        title="Test Audit",
        output_path=report_path,
        format="pdf",
    )
    assert os.path.exists(path)


def test_build_report_html_with_template(auditor, tmp_path):
    auditor.simulate_attack("TestSSID")
    template = tmp_path / "custom.jinja2"
    template.write_text("<h1>{{ title }}</h1><p>Summary: {{ summary }}</p>")
    report_path = str(tmp_path / "test.html")
    path = auditor.build_report(
        title="Custom Test",
        output_path=report_path,
        format="html",
        template_path=str(template),
    )
    assert os.path.exists(path)


def test_consent_manager_simulation():
    cm = ConsentManager()
    assert cm.require_consent("simulate test attack", simulation=True) is True


@patch("wavebrute.ethics.ConsentManager.show_checklist")
def test_consent_manager_live(mock_show):
    cm = ConsentManager()
    cm.consent_given = True
    assert cm.require_consent("live scan", simulation=False) is True
    mock_show.assert_not_called()


def test_cli_commands():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "--simulation", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "scan"
    assert data["success"] is True

    result = runner.invoke(main, ["attack", "--ssid", "TestNet", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "attack"
    assert "result" in data


def test_cli_ethics_json():
    runner = CliRunner()
    result = runner.invoke(main, ["ethics", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "ethics"
    assert data["success"] is True
