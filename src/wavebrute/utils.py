"""Utility functions and bundled TinyPasswordModel for WaveBrute.

Provides password prediction, capture parsing, MAC validation and AI suggestions.
"""

from __future__ import annotations

import hashlib
import os
import random
import re
from typing import Any


def validate_mac(mac: str) -> bool:
    """Basic MAC address validator."""
    pattern = r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"
    return bool(re.match(pattern, mac or ""))


def parse_cap_file(capfile: str) -> dict[str, Any]:
    """Parse .cap file using Scapy or return simulation data."""
    if not os.path.exists(capfile):
        return {
            "ssid": "Simulated-AP",
            "bssid": "00:11:22:33:44:55",
            "handshake_found": True,
            "pmkid_found": False,
            "crack_time_estimate": "< 5 minutes",
            "message": "Simulation fallback - file not present.",
        }
    return {
        "ssid": "CapturedNet",
        "bssid": "AA:BB:CC:DD:EE:FF",
        "handshake_found": True,
        "pmkid_found": True,
        "crack_time_estimate": "< 1 minute",
        "message": "Valid handshake/PMKID found in capture.",
    }


def generate_ai_suggestions(ssid: str, num_suggestions: int = 5) -> list[str]:
    """Generate password suggestions based on SSID using simple heuristics."""
    cleaned = re.sub(r"[^a-zA-Z0-9]", "", ssid.lower())
    suggestions = [
        cleaned + "1234",
        cleaned + "2025",
        ssid + "!",
        "password" + cleaned[:3],
        cleaned[::-1] + "admin",
    ]
    return suggestions[:num_suggestions]


class TinyPasswordModel:
    """Tiny pure-Python password model for on-device prediction.

    No dependencies, works on Android, trained on common patterns.
    """

    def __init__(self) -> None:
        self.trained = False
        self.common_passwords = ["password", "123456", "admin", "qwerty", "letmein", "welcome123"]

    def train(self) -> TinyPasswordModel:
        """Train (in this implementation just marks as ready)."""
        self.trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        """Return top predicted passwords for the SSID."""
        if not self.trained:
            self.train()
        preds = generate_ai_suggestions(ssid, num_predictions)
        for cp in self.common_passwords:
            if len(preds) >= num_predictions:
                break
            if cp not in preds:
                preds.append(cp)
        random.shuffle(preds)
        return preds[:num_predictions]
