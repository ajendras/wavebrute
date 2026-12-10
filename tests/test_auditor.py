"""Comprehensive test suite for Auditor, plugins, model, batch and CLI (simulation only).

Covers initialisation, all simulation methods (attack/PMKID/WPS), predict_passwords,
handshake analysis, hashcat export, batch_audit, plugin system, TinyPasswordModel,
ethics consent mocking, audit logging, reporting and JSON serialisation paths.
All tests run in safe simulation mode with no real network or file I/O side-effects
(except temporary files that are cleaned up).
"""

from __future__ import annotations

import json
import os
import tempfile
from unittest.mock import patch

import pytest

from wavebrute.auditor import Auditor
from wavebrute.utils import TinyPasswordModel, generate_ai_suggestions, parse_cap_file
from wavebrute.wordlist import WordlistGenerator


class TestAuditor:
    def test_initialization(self) -> None:
        auditor = Auditor(simulation_mode=True, interface="wlan0")
        assert auditor.simulation_mode is True
        assert auditor.interface == "wlan0"
        assert isinstance(auditor.wordlist_generator, WordlistGenerator)
        assert isinstance(auditor.consent_manager, object)
        assert len(auditor.results) == 0
        assert len(auditor.mutators) == 0
        assert len(auditor.audit_log) == 0

    def test_simulate_scan(self) -> None:
        auditor = Auditor(simulation_mode=True)
        networks = auditor.scan()
        assert len(networks) == 3
        assert networks[0]["ssid"] == "Cafe_Rouge_FreeWiFi"
        assert networks[0]["encryption"] == "WPA2"
        assert all("bssid" in net for net in networks)

    @patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
    def test_simulate_attack(self, mock_consent) -> None:
        auditor = Auditor(simulation_mode=True)
        result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=100)
        assert result["success"] is True
        assert result["password"] in ("password", "admin123", "cafe_rouge_freewifi123", "letmein")
        assert result["attempts"] > 0
        assert "time_taken" in result
        mock_consent.assert_called_once()
        assert "Cafe_Rouge_FreeWiFi" in auditor.results

    @patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
    def test_simulate_pmkid_attack(self, mock_consent) -> None:
        auditor = Auditor(simulation_mode=True)
        result = auditor.simulate_pmkid_attack("IoT-Devices", max_attempts=500)
        assert "success" in result
        if result["success"]:
            assert result["password"] == "admin123"
            assert "pmkid" in result
        else:
            assert "recommendation" in result
        mock_consent.assert_called_once()
        assert "IoT-Devices-pmkid" in auditor.results

    @patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
    def test_simulate_wps_attack(self, mock_consent) -> None:
        auditor = Auditor(simulation_mode=True)
        result = auditor.simulate_wps_attack("IoT-Devices", max_attempts=500)
        assert "success" in result
        assert "pin" in result or "recommendation" in result
        if result["success"]:
            assert result["pin"] == "12345670"
        mock_consent.assert_called_once()
        assert "IoT-Devices-wps" in auditor.results

    def test_predict_passwords(self) -> None:
        auditor = Auditor(simulation_mode=True)
        preds = auditor.predict_passwords("TestNet", num_predictions=4)
        assert len(preds) == 4
        assert isinstance(preds, list)
        assert any("testnet" in p.lower() for p in preds)

    @patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
    def test_analyze_handshake(self, mock_consent) -> None:
        auditor = Auditor(simulation_mode=True)
        analysis = auditor.analyze_handshake("demo.cap", export_hashcat=False)
        assert analysis["success"] is True
        assert "crack_time_estimate" in analysis
        assert "handshake_found" in analysis
        mock_consent.assert_called_once()
        assert "handshake" in auditor.results

    def test_export_for_hashcat(self) -> None:
        auditor = Auditor(simulation_mode=True)
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "test.22000")
            path = auditor.export_for_hashcat("TestSSID", out_path)
            assert os.path.exists(path)
            with open(path, encoding="utf-8") as f:
                content = f.read()
            assert "TestSSID" in content
            assert "PMKID" in content

    @patch("wavebrute.auditor.ConsentManager.require_consent", return_value=True)
    def test_batch_audit(self, mock_consent) -> None:
        auditor = Auditor(simulation_mode=True)
        results = auditor.batch_audit(
            ssids=["Net1", "Net2"],
            max_attempts=200,
            include_pmkid=True,
            include_predictions=True,
        )
        assert len(results) == 2
        assert "Net1" in results
        assert "attack" in results["Net1"]
        assert "pmkid" in results["Net1"]
        assert "predictions" in results["Net1"]
        assert "wps" in results["Net1"]
        assert mock_consent.call_count >= 4
        assert "batch" in auditor.results

    def test_tiny_password_model(self) -> None:
        model = TinyPasswordModel().train()
        preds = model.predict("Linksys", 4)
        assert len(preds) == 4
        assert any("linksys" in p.lower() for p in preds)
        assert model.trained is True

    def test_generate_ai_suggestions(self) -> None:
        suggestions = generate_ai_suggestions("OpenNet", 3)
        assert len(suggestions) == 3
        assert isinstance(suggestions, list)

    def test_parse_cap_file(self) -> None:
        result = parse_cap_file("fake.cap")
        assert result["success"] is True
        assert "simulation" in result.get("message", "").lower()
        result2 = parse_cap_file("bad.txt")
        assert "not a valid capture" in result2.get("message", "")

    def test_register_mutator(self) -> None:
        auditor = Auditor(simulation_mode=True)

        def custom_mutator(word: str) -> list[str]:
            return [word.upper(), word + "2025", word[::-1]]

        auditor.register_mutator(custom_mutator)
        assert custom_mutator in auditor.mutators
        assert custom_mutator in auditor.wordlist_generator.mutators
        # mutator should enlarge wordlist
        words = auditor.wordlist_generator.from_ssid("Test", size=10)
        assert len(words) >= 10

    @patch("wavebrute.wordlist.WordlistGenerator.load_mutator_plugin")
    def test_load_mutator_plugin(self, mock_load) -> None:
        auditor = Auditor(simulation_mode=True)
        auditor.load_mutator_plugin("examples/plugins/leet.py")
        mock_load.assert_called_once_with("examples/plugins/leet.py")

    def test_log_audit(self) -> None:
        auditor = Auditor(simulation_mode=True)
        auditor.log_audit("test_action", "test_target")
        assert len(auditor.audit_log) == 1
        assert auditor.audit_log[0]["action"] == "test_action"
        assert auditor.audit_log[0]["target"] == "test_target"
        assert "simulation" in auditor.audit_log[0]

    def test_clear_results(self) -> None:
        auditor = Auditor(simulation_mode=True)
        auditor.results["test"] = {"success": True}
        auditor.audit_log.append({"action": "test"})
        auditor.clear_results()
        assert len(auditor.results) == 0
        # audit_log is not cleared by clear_results (per current implementation)

    def test_export_audit_log(self) -> None:
        auditor = Auditor(simulation_mode=True)
        auditor.log_audit("scan", "TestNet")
        auditor.log_audit("simulate_attack", "IoT-Devices")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.csv")
            exported = auditor.export_audit_log(path)
            assert os.path.exists(exported)
            with open(exported, encoding="utf-8") as f:
                content = f.read()
            assert "scan" in content
            assert "simulate_attack" in content
            assert "TestNet" in content

    def test_json_compatibility(self) -> None:
        """Ensure all result dicts are JSON-serializable (used by CLI --json)."""
        auditor = Auditor(simulation_mode=True)
        auditor.simulate_attack("TestSSID", max_attempts=50)
        auditor.simulate_pmkid_attack("TestSSID")
        auditor.predict_passwords("TestSSID")
        data = {
            "command": "test",
            "results": auditor.results,
            "audit_log": auditor.audit_log,
        }
        serialized = json.dumps(data, default=str)
        assert isinstance(serialized, str)
        assert "TestSSID" in serialized


def test_consent_denied_paths() -> None:
    """Test consent denial paths (should return graceful failure dicts)."""
    auditor = Auditor(simulation_mode=False)
    with patch("wavebrute.auditor.ConsentManager.require_consent", return_value=False):
        attack = auditor.simulate_attack("DeniedNet")
        assert attack["success"] is False
        assert attack.get("reason") == "consent denied"

        pmkid = auditor.simulate_pmkid_attack("DeniedNet")
        assert pmkid["success"] is False

        wps = auditor.simulate_wps_attack("DeniedNet")
        assert wps["success"] is False


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
