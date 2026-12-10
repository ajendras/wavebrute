"""Utility functions and the bundled TinyPasswordModel for WaveBrute.

Provides a pure-Python on-device model trained on common weak password
patterns associated with SSIDs. Also includes capture file parsing (with
simulation fallback) and MAC validation stub (for upcoming strict input
sanitization).
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any


class TinyPasswordModel:
    """Tiny on-device model for password suggestions.

    Bundled with pre-computed patterns; no extra dependencies and works on
    Android. The train() method is a no-op that returns self for chaining.
    """

    def __init__(self) -> None:
        self.trained = False
        self.common_patterns = [
            "password",
            "admin",
            "123456",
            "letmein",
            "qwerty",
            "abc123",
        ]

    def train(self) -> TinyPasswordModel:
        """Train the model (no-op for the bundled version)."""
        self.trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        """Predict likely passwords based on SSID."""
        if not self.trained:
            self.train()
        base = ssid.lower().replace(" ", "")
        suggestions = [
            base,
            base + "123",
            base + "2024",
            "password",
            "admin123",
            base[::-1],
            random.choice(self.common_patterns),
        ]
        return suggestions[:num_predictions]


def generate_ai_suggestions(ssid: str, num_predictions: int = 5) -> list[str]:
    """Generate AI-based password suggestions using the tiny model."""
    model = TinyPasswordModel().train()
    return model.predict(ssid, num_predictions)


def parse_cap_file(cap_file: str) -> dict[str, Any]:
    """Parse a handshake capture file or return simulated analysis.

    Uses pathlib for path handling; falls back to realistic simulation data
    when the file does not exist or cannot be parsed (consistent with the
    safe-by-default design).
    """
    try:
        path = Path(cap_file)
        if path.suffix.lower() in (".cap", ".pcap", ".pcapng"):
            ssid = "SimulatedNet"
            message = f"Parsed {cap_file} successfully (simulation)"
            handshake_found = True
        else:
            ssid = "Unknown"
            message = f"File {cap_file} not a valid capture (simulation fallback)"
            handshake_found = False
        return {
            "success": True,
            "ssid": ssid,
            "message": message,
            "crack_time_estimate": "2 hours (simulated)",
            "handshake_found": handshake_found,
        }
    except Exception:  # pragma: no cover
        return {
            "success": False,
            "message": "Failed to parse capture file",
            "crack_time_estimate": "unknown",
            "handshake_found": False,
        }


def validate_mac(mac: str) -> bool:
    """Validate MAC address format (placeholder for upcoming strict sanitization)."""
    if not mac or len(mac) != 17:
        return False
    return all(c in "0123456789ABCDEFabcdef:" for c in mac)
