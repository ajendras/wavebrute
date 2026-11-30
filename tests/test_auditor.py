"""Comprehensive test suite for Auditor (all tests run in safe simulation mode).

Covers scanning, attack simulations (brute-force, PMKID, WPS), handshake
analysis, hashcat export, batch auditing, consent enforcement, the plugin
system, and the bundled TinyPasswordModel. All tests use mocked consent
to keep them fast and safe.
"""

import os
from unittest.mock import MagicMock, patch

import pytest

from wavebrute import Auditor
from wavebrute.utils import TinyPasswordModel


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_scan_simulation(mock_consent: MagicMock) -> None:
    """Test simulated network scan returns realistic data."""
    auditor = Auditor(simulation_mode=True)
    networks = auditor.scan()
    assert len(networks) == 4
    ssids = {n["ssid"] for n in networks}
    assert "Cafe_Rouge_FreeWiFi" in ssids
    assert "IoT-Devices" in ssids
    assert all("ai_hint" in n and "timestamp" in n for n in networks)
    mock_consent.assert_called_with("simulated network scan")


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_simulate_attack(mock_consent: MagicMock) -> None:
    """Test in-memory brute-force simulation with AI augmentation."""
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=500)
    assert result["type"] == "brute_force_simulation"
    assert result["ssid"] == "Cafe_Rouge_FreeWiFi"
    assert isinstance(result["success"], bool)
    assert "recommendations" in result and len(result["recommendations"]) == 5
    assert result["simulation"] is True
    assert "ai_suggestions_used" in result
    mock_consent.assert_called_with("simulated attack on 'Cafe_Rouge_FreeWiFi'")


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_simulate_pmkid_attack(mock_consent: MagicMock) -> None:
    """Test PMKID attack simulation."""
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_pmkid_attack("NETGEAR_Guest", max_attempts=1000)
    assert result["type"] == "pmkid_simulation"
    assert result["attack_type"] == "PMKID"
    assert "notes" in result
    assert any("PMKID" in r for r in result["recommendations"])
    assert result["simulation"] is True
    mock_consent.assert_called_with("simulated PMKID attack on 'NETGEAR_Guest'")


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_simulate_wps_attack(mock_consent: MagicMock) -> None:
    """Test WPS PIN simulation (includes deterministic success path)."""
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_wps_attack("IoT-Devices", max_attempts=3000)
    assert result["type"] == "wps_simulation"
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert "Disable WPS completely on all routers" in result["recommendations"]
    assert result["simulation"] is True
    mock_consent.assert_called_with("simulated WPS attack on 'IoT-Devices'")


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_analyze_handshake_simulation(mock_consent: MagicMock) -> None:
    """Test handshake analysis falls back to simulation for missing/invalid files."""
    auditor = Auditor(simulation_mode=True)
    analysis = auditor.analyze_handshake("missing.cap")
    assert analysis["has_handshake"] is True
    assert analysis["simulation"] is True
    assert "crack_time_estimate" in analysis
    assert analysis["file"] == "missing.cap"
    mock_consent.assert_called_with("handshake analysis")


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_export_for_hashcat(mock_consent: MagicMock) -> None:
    """Test generation of hashcat-compatible .22000 file."""
    auditor = Auditor(simulation_mode=True)
    path = auditor.export_for_hashcat("TestRouter")
    assert os.path.isfile(path)
    assert path.endswith(".22000")
    with open(path, encoding="utf-8") as f:
        content = f.read()
    assert "# WaveBrute Hashcat Export" in content
    assert "hashcat -m 22000" in content
    os.unlink(path)
    mock_consent.assert_called()


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_batch_audit(mock_consent: MagicMock) -> None:
    """Test batch auditing of multiple networks with optional PMKID/predictions."""
    auditor = Auditor(simulation_mode=True)
    results = auditor.batch_audit(
        ["Net1", "Net2"],
        max_attempts=300,
        include_pmkid=True,
        include_predictions=True,
    )
    assert len(results) >= 6
    types = [r.get("type") for r in results]
    assert "brute_force_simulation" in types
    assert "pmkid_simulation" in types
    assert "password_predictions" in types
    mock_consent.assert_called_with("batch audit on 2 network(s)")


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=False)
def test_consent_denied(mock_consent: MagicMock) -> None:
    """Test that PermissionError is raised when consent is denied."""
    auditor = Auditor(simulation_mode=True)
    with pytest.raises(PermissionError, match="Ethics Guard denied"):
        auditor.simulate_attack("TestNet")
    mock_consent.assert_called()


def test_tiny_model() -> None:
    """Test the bundled TinyPasswordModel directly."""
    model = TinyPasswordModel().train()
    preds = model.predict("CafeWiFi", 5)
    assert len(preds) == 5
    assert all(isinstance(p, str) for p in preds)


def test_register_mutator() -> None:
    """Test custom mutator registration (plugin system)."""
    auditor = Auditor(simulation_mode=True)

    def test_mutator(word: str) -> list[str]:
        return [word + "TEST123", word.upper() + "2025"]

    auditor.register_mutator(test_mutator)
    result = auditor.simulate_attack("TestNet", max_attempts=100)
    assert result["type"] == "brute_force_simulation"
    # mutator was used; exact success is non-deterministic but execution succeeded
    assert "ai_suggestions_used" in result
