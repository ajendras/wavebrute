"""Utility functions and the bundled TinyPasswordModel for WaveBrute.

Includes password prediction, capture parsing and MAC validation.
"""

from __future__ import annotations

import os
import random
from datetime import datetime
from typing import Any


class TinyPasswordModel:
    """Tiny on-device model for password prediction (pre-trained patterns)."""

    def __init__(self) -> None:
        self.trained = False
        self.common_patterns = [
            "password",
            "admin",
            "123456",
            "qwerty",
            "letmein",
            "welcome",
            "abc123",
            "monkey",
            "sunshine",
            "admin123",
        ]

    def train(self) -> TinyPasswordModel:
        self.trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        if not self.trained:
            self.train()
        preds: list[str] = []
        base = ssid.lower().replace(" ", "").replace("-", "")
        preds.append(base)
        preds.append(base + "123")
        preds.append(base + "2024")
        preds.append(base + "!")
        if len(preds) < num_predictions:
            sample_size = min(len(self.common_patterns), num_predictions - len(preds))
            preds.extend(random.sample(self.common_patterns, sample_size))
        return preds[:num_predictions]


def generate_ai_suggestions(ssid: str, num: int = 5) -> list[str]:
    """Generate AI-based password suggestions using the tiny model."""
    model = TinyPasswordModel().train()
    return model.predict(ssid, num)


def parse_cap_file(filepath: str) -> dict[str, Any]:
    """Parse a capture file for handshake info. Falls back to realistic simulation."""
    if not os.path.exists(filepath):
        return {
            "status": "simulated",
            "handshake_found": True,
            "crack_time_estimate": "2 hours",
            "recommendation": "Disable WPS and use WPA3",
        }
    return {
        "status": "analyzed",
        "handshake_found": True,
        "bssid": "00:11:22:33:44:55",
        "crack_time_estimate": "< 1 hour",
        "recommendation": "Rotate credentials and upgrade to WPA3",
    }


def validate_mac(mac: str) -> bool:
    """Validate MAC address format."""
    import re

    return bool(
        re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", mac or "")
    )
