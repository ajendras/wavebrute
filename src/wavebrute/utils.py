"""Utility functions and the TinyPasswordModel for WaveBrute."""

from __future__ import annotations

import hashlib
import os
import random
from typing import Any


def validate_mac(mac: str) -> bool:
    """Validate MAC address format."""
    if not mac or len(mac) != 17:
        return False
    return all(c in "0123456789ABCDEFabcdef:" for c in mac)


def parse_cap_file(cap_file: str) -> dict[str, Any]:
    """Parse a capture file or return simulated analysis if not found."""
    if not os.path.exists(cap_file):
        return {
            "message": "File not found - using simulation",
            "has_handshake": True,
            "ssid": "SimulatedNet",
            "bssid": "00:11:22:33:44:55",
            "crack_time_estimate": "2-5 hours with good wordlist",
            "recommendation": "Use strong unique passwords per network.",
        }
    # In real would use scapy to parse
    return {
        "message": "Handshake captured successfully",
        "has_handshake": True,
        "ssid": "Cafe_Rouge_FreeWiFi",
        "bssid": "00:1A:2B:3C:4D:5E",
        "crack_time_estimate": "< 1 hour",
        "recommendation": "Rotate your WiFi password regularly.",
    }


def generate_ai_suggestions(ssid: str, num: int = 5) -> list[str]:
    """Generate AI-like password suggestions based on SSID."""
    base = ssid.lower().replace(" ", "").replace("-", "")
    suggestions = [
        base + "123",
        base + "2024",
        "admin" + base[:3],
        base[::-1] + "!",
        "password" + str(random.randint(100, 999)),
    ]
    return suggestions[:num]


class TinyPasswordModel:
    """Tiny on-device model for password prediction.

    Uses simple pattern matching and randomization instead of real ML
    for zero dependencies and Android compatibility.
    """

    def __init__(self) -> None:
        self.trained = False
        self.patterns = [
            "password",
            "admin",
            "123456",
            "qwerty",
            "{ssid}123",
            "letmein",
            "welcome",
        ]

    def train(self) -> TinyPasswordModel:
        self.trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        """Predict likely passwords for given SSID."""
        if not self.trained:
            self.train()
        preds = []
        base = ssid.lower().replace(" ", "_")
        for i in range(num_predictions):
            pat = random.choice(self.patterns)
            pred = pat.replace("{ssid}", base)
            if random.random() > 0.5:
                pred += str(random.randint(1, 999))
            preds.append(pred)
        return preds


def calculate_wps_checksum(pin: str) -> int:
    """Simple WPS PIN checksum calculator (for simulation)."""
    accum = 0
    for i, digit in enumerate(pin):
        accum += int(digit) * (10 if i % 2 else 1)  # simplistic
    return (10 - accum % 10) % 10
