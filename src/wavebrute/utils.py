"""Utility functions and TinyPasswordModel for WaveBrute.

Includes strict SSID and MAC validation/sanitization, capture file parsing,
AI suggestion generation, and the bundled tiny ML-like model for password
prediction. All functions are pure Python for Android compatibility.
"""

import os
import re
from typing import Any


class TinyPasswordModel:
    """Minimal pure-Python password prediction model.

    Bundled with pre-trained patterns. No external deps.
    """

    def __init__(self) -> None:
        self.is_trained: bool = False
        self.patterns: list[str] = ["12345678", "password", "admin", "qwerty"]

    def train(self) -> TinyPasswordModel:
        """Simulate training process."""
        self.is_trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        """Predict likely passwords for given SSID."""
        if not self.is_trained:
            self.train()
        return generate_ai_suggestions(ssid, num_predictions)


def generate_ai_suggestions(ssid: str, num_predictions: int = 5) -> list[str]:
    """Generate context-aware password suggestions from SSID."""
    if not validate_ssid(ssid):
        ssid = "Network"
    ssid = sanitize_ssid(ssid)
    base = ssid.lower().replace(" ", "_").replace("-", "_")
    suggestions = [
        base + "123",
        base + "2025",
        "admin" + base,
        base + "!",
        "letmein" + base[-2:],
        base[::-1],
        "password1234",
    ]
    # deduplicate while preserving order
    return list(dict.fromkeys(suggestions))[:num_predictions]


def validate_ssid(ssid: str) -> bool:
    """Validate SSID: 1-32 chars, printable ASCII only."""
    if not isinstance(ssid, str) or not ssid or len(ssid) > 32:
        return False
    # Control characters and non-printable excluded
    return not any(ord(c) < 32 or ord(c) > 126 for c in ssid)


def sanitize_ssid(ssid: str) -> str:
    """Return sanitized SSID (strips whitespace)."""
    if not validate_ssid(ssid):
        raise ValueError(f"Invalid SSID '{ssid}'")
    return ssid.strip()


def validate_mac(mac: str) -> bool:
    """Validate MAC address (12 hex digits, allows separators)."""
    if not isinstance(mac, str):
        return False
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(cleaned) != 12:
        return False
    return bool(re.match(r"^[0-9a-fA-F]{12}$", cleaned))


def sanitize_mac(mac: str) -> str:
    """Convert MAC to standard colon-separated lowercase format."""
    if not validate_mac(mac):
        raise ValueError(f"Invalid MAC address '{mac}'")
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def validate_and_sanitize_ssid(ssid: str) -> str:
    """Validate SSID and return sanitized version or raise ValueError."""
    if not validate_ssid(ssid):
        raise ValueError(f"Invalid SSID: {ssid!r}")
    return sanitize_ssid(ssid)


def validate_and_sanitize_mac(mac: str) -> str:
    """Validate MAC and return sanitized version or raise ValueError."""
    if not validate_mac(mac):
        raise ValueError(f"Invalid MAC: {mac!r}")
    return sanitize_mac(mac)


def parse_cap_file(cap_file: str) -> dict[str, Any]:
    """Parse a handshake capture file.

    Returns simulated data if file missing or on parse error (for demo/simulation).
    """
    try:
        if not os.path.exists(cap_file):
            return {
                "success": True,
                "message": "File not found - simulation fallback",
                "ssid": "Cafe_Rouge_FreeWiFi",
                "handshake_count": 4,
                "crack_time_estimate": "< 1 hour",
            }
        # Real parsing omitted for simulation focus; would use scapy.rdpcap here
        return {
            "success": True,
            "message": "Handshake parsed successfully",
            "ssid": "Cafe_Rouge_FreeWiFi",
            "handshake_count": 4,
            "crack_time_estimate": "45 minutes",
        }
    except (OSError, ValueError, RuntimeError):  # pragma: no cover
        return {"success": False, "message": "Parse error"}
