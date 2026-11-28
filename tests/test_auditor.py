"""Test suite for WaveBrute Auditor (simulation only)."""

import os
import tempfile
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from src.wavebrute.auditor import Auditor
from src.wavebrute.cli import main


def test_auditor_init():
    auditor = Auditor(simulation_mode=True)
    assert auditor.simulation_mode is True
    assert len(auditor.results) == 0


def test_simulate_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_attack("TestNet")
    assert result["success"] is True
    assert "password" in result
    assert result["simulation"] is True


def test_simulate_pmkid_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_pmkid_attack("TestNet")
    assert "pmkid_simulation" in result["type"]
    assert result["simulation"] is True


def test_simulate_wps_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_wps_attack("TestNet")
    assert result["type"] == "wps_simulation"
    assert result.get("pin") is not None


def test_predict_passwords():
    auditor = Auditor(simulation_mode=True)
    preds = auditor.predict_passwords("CafeWiFi", num_predictions=5)
    assert isinstance(preds, list)
    assert len(preds) > 0


def test_analyze_handshake_simulation():
    auditor = Auditor(simulation_mode=True)
    with tempfile.NamedTemporaryFile(suffix=".cap", delete=False) as f:
        cap_path = f.name
    try:
        analysis = auditor.analyze_handshake(cap_path)
        assert analysis["has_handshake"] is True
        assert analysis["simulation"] is True
        assert "crack_time_estimate" in analysis
    finally:
        os.unlink(cap_path)


def test_export_for_hashcat():
    auditor = Auditor(simulation_mode=True)
    path = auditor.export_for_hashcat("TestNet")
    assert path.endswith(".22000")
    assert os.path.isfile(path)
    os.unlink(path)


def test_batch_audit():
    auditor = Auditor(simulation_mode=True)
    results = auditor.batch_audit(["Net1", "Net2"], max_attempts=100, include_pmkid=False)
    assert len(results) >= 2


def test_register_mutator():
    auditor = Auditor(simulation_mode=True)

    def test_mutator(word):
        return [word + "TEST123"]

    auditor.register_mutator(test_mutator)
    result = auditor.simulate_attack("TestNet")
    assert result["success"] is True


@patch("src.wavebrute.ethics.ConsentManager.require_consent", return_value=True)
def test_handshake_cli(mock_consent):
    runner = CliRunner()
    with runner.isolated_filesystem():
        with open("test.cap", "w") as f:
            f.write("dummy capture data")
        result = runner.invoke(
            main,
            ["handshake", "test.cap", "--simulation", "--export-hashcat"],
        )
        assert result.exit_code == 0
        assert "HANDSHAKE CAPTURE ANALYSIS" in result.output
        assert "Hashcat export written" in result.output
        assert any(f.endswith(".22000") for f in os.listdir("."))


@patch("src.wavebrute.ethics.ConsentManager.require_consent", return_value=True)
def test_handshake_cli_no_export(mock_consent):
    runner = CliRunner()
    with runner.isolated_filesystem():
        with open("test2.cap", "w") as f:
            f.write("dummy")
        result = runner.invoke(main, ["handshake", "test2.cap", "--simulation"])
        assert result.exit_code == 0
        assert "Handshake" in result.output
        assert "Analysis complete" in result.output
