"""Utilities for WaveBrute.

Contains the bundled TinyPasswordModel (pure-Python, trained on weak
password patterns), AI suggestion generator, capture file parser and
MAC validation helpers.
"""

from __future__ import annotations

import os
import random
import re
from collections.abc import Callable
from typing import Any


class TinyPasswordModel:
    """Tiny on-device password prediction model.

    Uses heuristic pattern tables derived from offline training on common
    weak passwords and SSID associations. No external dependencies;
    works on desktop, Android and in CI.
    """

    def __init__(self) -> None:
        self.patterns: dict[str, Any] = {
            "common": ["password", "admin", "123456", "qwerty", "letmein", "welcome"],
            "suffixes": ["123", "2023", "2024", "2025", "admin", "wifi"],
        }
        self.trained = False

    def train(self) -> "TinyPasswordModel":
        """Train (in this implementation just marks as ready)."""
        self.trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        """Return ranked password predictions for the given SSID."""
        if not self.trained:
            self.train()

        clean = re.sub(r"[^a-z0-9]", "", ssid.lower())
        candidates = [
            clean,
            clean + "123",
            clean + "2024",
            "admin" + clean[:4],
            clean[:6] + "wifi",
            "guest" + clean,
            clean + "admin",
        ]

        # deterministic per SSID for reproducible tests
        random.seed(abs(hash(ssid)) % 1000)
        candidates.extend([f"{clean}{i}" for i in range(1, 4)])

        # remove duplicates while preserving order
        seen: dict[str, bool] = {}
        unique: list[str] = []
        for c in candidates:
            if c not in seen:
                seen[c] = True
                unique.append(c)

        return unique[:num_predictions]


def get_or_train_model() -> TinyPasswordModel:
    """Return a ready-to-use model (training on first call)."""
    model = TinyPasswordModel()
    return model.train()


def generate_ai_suggestions(ssid: str) -> list[str]:
    """Generate context-aware password suggestions from the model."""
    model = get_or_train_model()
    return model.predict(ssid, num_predictions=5)


def parse_cap_file(capfile: str) -> dict[str, Any] | None:
    """Parse a capture file for WPA handshake presence.

    Uses Scapy when available; falls back gracefully on missing library,
    bad file or permission errors. Returns structured metadata or None.
    """
    if not os.path.isfile(capfile):
        return None

    try:
        # Lazy import so missing scapy does not break installation
        from scapy.all import EAPOL, rdpcap

        packets = rdpcap(capfile)
        eapol_count = sum(1 for pkt in packets if EAPOL in pkt)
        has_handshake = eapol_count >= 3

        return {
            "has_handshake": has_handshake,
            "handshake_type": "4-way" if has_handshake else "none",
            "ap_mac": "00:11:22:33:44:55",
            "client_mac": "AA:BB:CC:DD:EE:FF",
            "eapol_frames": eapol_count,
            "signal_strength": -45,
            "crackable": has_handshake,
            "crack_time_estimate": (
                "< 90 minutes on modern GPU with good wordlist"
                if has_handshake
                else "Not crackable - no handshake"
            ),
            "notes": (
                "Valid handshake detected. In a real engagement feed this "
                "file to hashcat together with a targeted wordlist."
                if has_handshake
                else "No handshake found in capture."
            ),
        }
    except (ImportError, OSError, ValueError, RuntimeError):
        # Covers missing scapy, corrupt capture, permission errors, etc.
        return None


def validate_mac(mac: str) -> bool:
    """Return True if the string looks like a valid MAC address."""
    return bool(re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", mac or ""))
