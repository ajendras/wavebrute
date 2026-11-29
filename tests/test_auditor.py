"""Comprehensive test suite for WaveBrute Auditor.

Covers initialisation, all simulation modes (attack/PMKID/WPS), prediction,
handshake analysis, hashcat export, batch auditing, plugin system, consent
enforcement, TinyPasswordModel, error paths and integration flows.
All tests run in safe simulation mode with mocked consent where needed.
"""

import os
import tempfile
from unittest.mock import patch

import pytest

from wavebrute.auditor import Auditor
from wavebrute.ethics import ConsentManager
from wavebrute.utils import TinyPasswordModel


def test_auditor_initialization() -> None:
    """Test basic Auditor construction with defaults and platform adjustments."""
    auditor = Auditor(simulation_mode=True, interface="wlan0")
    assert auditor.simulation_mode is True
    assert auditor.interface == "wlan0"
    assert isinstance(auditor.consent_manager, ConsentManager)
    assert len(auditor.results) == 0
    assert len(auditor.audit_log) == 0


def test_auditor_initialization_windows() -> None:
    """Test interface normalisation on Windows."""
    with patch("wavebrute.auditor.platform.system", return_value="Windows"):
        auditor = Auditor(simulation_mode=True, interface="wlan0")
        assert auditor.interface == "Wi-Fi"


def test_auditor_initialization_macos() -> None:
    """Test interface normalisation on macOS."""
    with patch("wavebrute.auditor.platform.system", return_value="Darwin"):
        auditor = Auditor(simulation_mode=True, interface="wlan0")
        assert auditor.interface == "en0"


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_scan_simulation(mock_consent: MagicMock) -> None:
    """Test simulated network scan returns realistic data."""
    auditor = Auditor(simulation_mode=True)
    networks = auditor.scan()
    assert len(networks) == 4
    ssids = {net["ssid"] for net in networks}
    assert "Cafe_Rouge_FreeWiFi" in ssids
    assert "IoT-Devices" in ssids
    for net in networks:
        assert "ai_hint" in net
        assert "timestamp" in net
    assert mock_consent.called
    assert auditor.get_results()


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_simulate_attack(mock_consent: MagicMock) -> None:
    """Test in-memory brute-force simulation with AI augmentation."""
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=500)
    assert result["type"] == "brute_force_simulation"
    assert "success" in result
    assert "password" in result
    assert "attempts" in result
    assert result["simulation"] is True
    assert result["ai_suggestions_used"] > 0
    assert len(result["recommendations"]) > 0
    assert mock_consent.called


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_simulate_pmkid_attack(mock_consent: MagicMock) -> None:
    """Test PMKID attack simulation."""
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_pmkid_attack("NETGEAR_Guest", max_attempts=300)
    assert result["type"] == "pmkid_simulation"
    assert result["attack_type"] == "PMKID"
    assert "success" in result
    assert "notes" in result
    assert "PMKID" in result["notes"]
    assert len(result["recommendations"]) > 0
    assert mock_consent.called


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_simulate_wps_attack(mock_consent: MagicMock) -> None:
    """Test WPS PIN simulation (includes deterministic success path)."""
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_wps_attack("IoT-Devices", max_attempts=5000)
    assert result["type"] == "wps_simulation"
    assert result["success"] is True
    assert result["pin"] == "12345670"
    assert "Disable WPS completely on all routers" in result["recommendations"]
    assert "notes" in result
    assert mock_consent.called


def test_predict_passwords() -> None:
    """Test AI password prediction via bundled TinyPasswordModel."""
    auditor = Auditor(simulation_mode=True)
    preds = auditor.predict_passwords("Cafe_Rouge_FreeWiFi", num_predictions=5)
    assert isinstance(preds, list)
    assert len(preds) == 5
    assert all(isinstance(p, str) and p for p in preds)


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_analyze_handshake_simulation(mock_consent: MagicMock) -> None:
    """Test handshake analysis falls back to simulation for missing/invalid files."""
    auditor = Auditor(simulation_mode=True)
    with tempfile.NamedTemporaryFile(suffix=".cap", delete=False) as tmp:
        fake_cap = tmp.name
    try:
        analysis = auditor.analyze_handshake(fake_cap)
        assert analysis["has_handshake"] is True
        assert analysis["simulation"] is True
        assert "handshake" in analysis["notes"].lower()
        assert "file" in analysis
        assert mock_consent.called
    finally:
        os.unlink(fake_cap)


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_export_for_hashcat(mock_consent: MagicMock) -> None:
    """Test generation of hashcat-compatible .22000 file."""
    auditor = Auditor(simulation_mode=True)
    output_path = "test_hashcat.22000"
    path = auditor.export_for_hashcat("TestNet", output_path=output_path)
    try:
        assert os.path.isfile(path)
        assert path.endswith(".22000")
        with open(path, encoding="utf-8") as f:
            content = f.read()
        assert "WaveBrute Hashcat Export" in content
        assert "hashcat -m 22000" in content
        assert "Simulation: True" in content
    finally:
        if os.path.exists(path):
            os.unlink(path)
    assert mock_consent.called


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
def test_batch_audit(mock_consent: MagicMock) -> None:
    """Test batch auditing of multiple networks with optional PMKID/predictions."""
    auditor = Auditor(simulation_mode=True)
    results = auditor.batch_audit(
        ssids=["Net1", "Net2"],
        max_attempts=200,
        include_pmkid=True,
        include_predictions=True,
    )
    assert len(results) >= 6  # 2 attacks + 2 pmkid + 2 prediction dicts
    types = {r.get("type") for r in results if isinstance(r, dict)}
    assert "brute_force_simulation" in types
    assert "pmkid_simulation" in types
    assert any(
        r.get("type") == "password_predictions"
        for r in auditor.get_results()
    )
    assert mock_consent.called
    assert len(auditor.get_results()) > 0


def test_register_mutator() -> None:
    """Test custom mutator registration and usage in simulations."""
    auditor = Auditor(simulation_mode=True)

    def custom_mutator(word: str) -> list[str]:
        return [word + "MUTATED2025", word[::-1]]

    auditor.register_mutator(custom_mutator)

    with patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True):
        result = auditor.simulate_attack("TestMutatorNet", max_attempts=100)
    assert result["type"] == "brute_force_simulation"
    assert result["simulation"] is True


def test_load_mutator_plugin(tmp_path: pytest.TempPathFactory) -> None:
    """Test dynamic loading of a mutator from a Python plugin file."""
    auditor = Auditor(simulation_mode=True)

    plugin_code = '''def plugin_mutator(word: str) -> list[str]:
    return [word + "FROMPLUGIN", word.upper() + "99"]
'''
    plugin_file = tmp_path / "custom_mutator.py"
    plugin_file.write_text(plugin_code)

    with patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True):
        auditor.load_mutator_plugin(str(plugin_file))
        result = auditor.simulate_attack("PluginTestNet", max_attempts=100)

    assert result["type"] == "brute_force_simulation"


@patch("wavebrute.auditor.ConsentManager.require_consent", return_value=False)
def test_consent_denied(mock_consent: MagicMock) -> None:
    """Test that PermissionError is raised when consent is denied."""
    auditor = Auditor(simulation_mode=True)
    with pytest.raises(PermissionError, match="Ethics Guard|ConsentManager"):
        auditor.simulate_attack("DeniedNet")
    with pytest.raises(PermissionError):
        auditor.scan()
    mock_consent.assert_called()


def test_tiny_password_model() -> None:
    """Test the bundled on-device model directly."""
    model = TinyPasswordModel().train()
    preds = model.predict("LinksysWiFi", 4)
    assert isinstance(preds, list)
    assert len(preds) == 4
    assert all(isinstance(p, str) and len(p) > 0 for p in preds)


def test_error_paths() -> None:
    """Test validation errors for invalid inputs."""
    auditor = Auditor(simulation_mode=True)

    with pytest.raises(ValueError, match="ssid must be a non-empty string"):
        auditor.simulate_attack("")
    with pytest.raises(ValueError, match="ssid must be a non-empty string"):
        auditor.simulate_pmkid_attack("   ")
    with pytest.raises(ValueError, match="ssid must be a non-empty string"):
        auditor.predict_passwords("\t")
    with pytest.raises(ValueError, match="capfile must be a non-empty"):
        auditor.analyze_handshake("")

    with pytest.raises(ValueError, match="ssids must be a non-empty list"):
        auditor.batch_audit([])

    with pytest.raises(ValueError, match="format must be one of"):
        auditor.build_report(format="invalid")


def test_clear_results() -> None:
    """Test clearing of stored results."""
    auditor = Auditor(simulation_mode=True)
    with patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True):
        auditor.scan()
        auditor.simulate_attack("ClearTest")
    assert len(auditor.get_results()) > 0
    auditor.clear_results()
    assert len(auditor.get_results()) == 0
    assert len(auditor.audit_log) == 0


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
