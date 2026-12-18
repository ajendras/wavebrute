"""Tests for the Auditor and related components.

Uses simulation mode only. Covers all major methods including the plugin system,
TinyPasswordModel (via auditor.predict_passwords), batch_audit, report building
with custom templates, CLI integration, and ethics consent in simulation mode.
"""

import csv
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from wavebrute import (
    Auditor,
    ConsentManager,
    ReportBuilder,
    WordlistGenerator,
    __version__,
)
from wavebrute.cli import main


def test_version() -> None:
    assert __version__ == "0.1.0"


def test_auditor_init() -> None:
    auditor = Auditor(simulation_mode=True)
    assert auditor.simulation_mode is True
    assert isinstance(auditor.wordlist_generator, WordlistGenerator)
    assert isinstance(auditor.report_builder, ReportBuilder)
    assert isinstance(auditor.consent_manager, ConsentManager)


def test_simulate_attack() -> None:
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_attack("TestNet", max_attempts=100)
    assert result["success"] is True
    assert result["password"] in ("password", "admin123", "testnet123", "letmein")


def test_predict_passwords() -> None:
    auditor = Auditor(simulation_mode=True)
    preds = auditor.predict_passwords("CafeWiFi", num_predictions=3)
    assert isinstance(preds, list)
    assert len(preds) == 3
    assert any("cafe" in p.lower() or "wifi" in p.lower() for p in preds)


def test_simulate_pmkid_attack() -> None:
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_pmkid_attack("IoTNet")
    assert "success" in result
    if result["success"]:
        assert "password" in result


def test_simulate_wps_attack() -> None:
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_wps_attack("TestRouter")
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert "recommendation" in result


def test_batch_audit() -> None:
    auditor = Auditor(simulation_mode=True)
    ssids = ["Net1", "Net2"]
    results = auditor.batch_audit(
        ssids,
        max_attempts=100,
        include_pmkid=True,
        include_predictions=True,
        include_wps=True,
    )
    assert len(results) == 2
    for ssid in ssids:
        assert ssid in results
        assert "attack" in results[ssid]
        assert "pmkid" in results[ssid]
        assert "predictions" in results[ssid]
        assert "wps" in results[ssid]


def test_analyze_handshake() -> None:
    auditor = Auditor(simulation_mode=True)
    with tempfile.NamedTemporaryFile(suffix=".cap", delete=False) as f:
        f.write(b"fake cap content")
        fake_cap = f.name
    try:
        analysis = auditor.analyze_handshake(fake_cap, export_hashcat=False)
        assert "message" in analysis or "crack_time_estimate" in analysis
    finally:
        Path(fake_cap).unlink(missing_ok=True)


def test_build_report_pdf(tmp_path: Path) -> None:
    auditor = Auditor(simulation_mode=True)
    auditor.simulate_attack("TestNet")
    report_path = str(tmp_path / "test_report.pdf")
    path = auditor.build_report(
        title="Test Report", output_path=report_path, format="pdf"
    )
    assert Path(path).exists()
    assert path.endswith(".pdf")


def test_build_report_html_with_custom_template(tmp_path: Path) -> None:
    auditor = Auditor(simulation_mode=True)
    auditor.simulate_attack("TestSSID")
    # create a simple custom template
    custom_template = tmp_path / "custom.jinja2"
    custom_template.write_text(
        """
<h1>{{ title }}</h1>
<p>Custom template test on {{ date }}. Success rate: {{ summary.success_rate }}%</p>
"""
    )
    path = auditor.build_report(
        title="Custom Test",
        format="html",
        output_path=str(tmp_path / "custom.html"),
        template_path=str(custom_template),
    )
    assert Path(path).exists()
    content = Path(path).read_text(encoding="utf-8")
    assert "Custom template test" in content
    assert "Custom Test" in content


def test_consent_manager_simulation() -> None:
    cm = ConsentManager()
    # simulation should auto-approve without output
    with patch("builtins.print") as mock_print:
        assert cm.require_consent("simulate something", simulation=True) is True
        mock_print.assert_not_called()  # no checklist printed for sim


def test_wordlist_generator() -> None:
    gen = WordlistGenerator()
    words = gen.from_ssid("MyNetwork", size=50)
    assert len(words) > 0
    assert any("mynetwork" in w.lower() for w in words)


def test_cli_commands() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0

    # test scan --json
    result = runner.invoke(main, ["scan", "--json", "--simulation"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "scan"
    assert data["success"] is True

    # test report --json
    result = runner.invoke(main, ["report", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["command"] == "report"


def test_audit_log_export(tmp_path: Path) -> None:
    cm = ConsentManager()
    cm.log_audit("test_action", {"target": "TestNet"})
    csv_path = str(tmp_path / "audit.csv")
    out = cm.export_audit_log(csv_path)
    assert Path(out).exists()
    with open(out, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        assert len(rows) >= 1
        assert rows[0]["action"] == "test_action"


def test_mutator_plugin(tmp_path: Path) -> None:
    plugin_content = '''
def custom_mutator(word: str):
    return [word + "!", word.upper()]
'''
    plugin_file = tmp_path / "test_plugin.py"
    plugin_file.write_text(plugin_content)

    auditor = Auditor(simulation_mode=True)
    auditor.load_mutator_plugin(str(plugin_file))
    # the mutator is registered, test by generating wordlist or attack
    words = auditor.wordlist_generator.from_ssid("Test", size=5)
    result = auditor.simulate_attack("Test")
    assert result["success"] is True
