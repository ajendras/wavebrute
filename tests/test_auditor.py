"""Tests for the Auditor and supporting utilities."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from wavebrute.auditor import Auditor
from wavebrute.ethics import ConsentManager
from wavebrute.utils import (
    TinyPasswordModel,
    generate_ai_suggestions,
    parse_cap_file,
    validate_and_sanitize_ssid,
    validate_ssid,
)
from wavebrute.wordlist import WordlistGenerator


def test_tiny_password_model_train_and_predict():
    model = TinyPasswordModel().train()
    predictions = model.predict("MyNetwork", 4)
    assert len(predictions) > 0
    assert isinstance(predictions, list)


def test_generate_ai_suggestions():
    suggestions = generate_ai_suggestions("TestWiFi", 6)
    assert len(suggestions) == 6
    assert any("testwifi" in s.lower() for s in suggestions)


def test_validate_ssid():
    validate_ssid("ValidNet")
    with pytest.raises(TypeError):
        validate_ssid(None)
    with pytest.raises(TypeError):
        validate_ssid(123)
    with pytest.raises(ValueError):
        validate_ssid("")
    with pytest.raises(ValueError):
        validate_ssid("a" * 40)


def test_validate_and_sanitize_ssid():
    assert validate_and_sanitize_ssid("  My SSID!  ") == "My SSID!"
    with pytest.raises(TypeError):
        validate_and_sanitize_ssid(42)


def test_auditor_simulation_mode():
    auditor = Auditor(simulation_mode=True, interface="wlan0")
    assert auditor.simulation_mode
    networks = auditor.scan()
    assert len(networks) == 3
    assert networks[0]["ssid"] == "Cafe_Rouge_FreeWiFi"


def test_simulate_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=100)
    assert result["success"]
    assert result["password"] in (
        "password",
        "admin123",
        "cafe_rouge_freewifi123",
        "letmein",
    )


def test_simulate_pmkid_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_pmkid_attack("IoT-Devices")
    assert "success" in result


def test_simulate_wps_attack():
    auditor = Auditor(simulation_mode=True)
    result = auditor.simulate_wps_attack("IoT-Devices")
    assert result["success"]
    assert result["pin"] == "12345670"


def test_predict_passwords():
    auditor = Auditor(simulation_mode=True)
    preds = auditor.predict_passwords("Linksys-5G", 3)
    assert len(preds) == 3


def test_analyze_handshake():
    auditor = Auditor(simulation_mode=True)
    analysis = auditor.analyze_handshake("nonexistent.cap")
    assert analysis["simulation"] is True


def test_export_for_hashcat(tmp_path: Path):
    auditor = Auditor(simulation_mode=True)
    out_path = str(tmp_path / "test.22000")
    path = auditor.export_for_hashcat("TestNet", out_path)
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as f:
        content = f.read()
    assert "TestNet" in content


def test_batch_audit():
    auditor = Auditor(simulation_mode=True)
    results = auditor.batch_audit(
        ["Net1", "Net2"], max_attempts=100, include_wps=False
    )
    assert len(results) == 2
    assert "attack" in results["Net1"]
    assert "predictions" in results["Net1"]


def test_register_mutator():
    auditor = Auditor(simulation_mode=True)

    def test_mutator(w: str) -> list[str]:
        return [w + "!!"]

    auditor.register_mutator(test_mutator)
    result = auditor.simulate_attack("Test", max_attempts=5)
    assert isinstance(result, dict)


@patch.object(ConsentManager, "require_consent", return_value=False)
def test_consent_denied(mock_require):
    auditor = Auditor(simulation_mode=False)
    result = auditor.simulate_attack("ProtectedNet")
    assert not result.get("success", True)
    assert result.get("reason") == "consent denied"


def test_plugin_loading(tmp_path: Path):
    plugin_code = '''def seasonal_mutator(word: str):
    return [word + "2024", word + "Summer"]
MUTATORS = [seasonal_mutator]
'''
    p = tmp_path / "test_plugin.py"
    p.write_text(plugin_code)
    gen = WordlistGenerator()
    gen.load_mutator_plugin(str(p))
    assert len(getattr(gen, "mutators", [])) > 0


def test_parse_cap_file_simulation():
    analysis = parse_cap_file("missing.cap")
    assert analysis["simulation"] is True
    assert "message" in analysis
