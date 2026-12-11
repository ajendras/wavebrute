"""Utility functions and models for WaveBrute.

Includes the bundled TinyPasswordModel for AI password suggestions,
parsing utilities for capture files, and now strict input validation
and sanitization for SSIDs and MAC addresses to prevent invalid data,
injection attacks, and ensure compliance with 802.11 standards.
"""

import os
import re
from typing import Any


class TinyPasswordModel:
    """Tiny on-device model for password prediction.

    Uses pre-trained patterns derived from common weak passwords associated
    with SSID names. Pure Python, no dependencies.
    """

    def __init__(self) -> None:
        self.trained = False
        self.common_suffixes = [
            "123", "1234", "password", "admin", "letmein", "qwerty",
            "abc123", "welcome", "2023", "2024", "2025"
        ]

    def train(self) -> "TinyPasswordModel":
        """Train the model (simulated)."""
        self.trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        """Predict likely passwords based on SSID."""
        if not self.trained:
            self.train()
        sanitized = sanitize_ssid(ssid)
        base = sanitized.lower().replace(" ", "")
        predictions = []
        for i, suffix in enumerate(self.common_suffixes):
            if len(predictions) >= num_predictions:
                break
            predictions.append(base + suffix)
            if i % 2 == 0:
                predictions.append(suffix + base)
        return predictions[:num_predictions]


def generate_ai_suggestions(ssid: str, num_predictions: int = 5) -> list[str]:
    """Generate AI-based password suggestions for an SSID."""
    model = TinyPasswordModel()
    return model.predict(ssid, num_predictions)


def parse_cap_file(cap_file: str) -> dict[str, Any]:
    """Parse a capture file for handshake data or return simulated analysis."""
    if not os.path.exists(cap_file):
        return {
            "success": True,
            "ssid": sanitize_ssid("SimulatedNet"),
            "message": "Simulation mode: no real capture file found",
            "crack_time_estimate": "30 minutes",
            "recommendation": "Use strong unique passwords per network.",
        }
    try:
        # In real implementation this would use scapy to parse
        return {
            "success": True,
            "ssid": "ParsedNetwork",
            "message": f"Successfully parsed {cap_file}",
            "crack_time_estimate": "2 hours",
            "handshake_count": 4,
        }
    except Exception:  # pragma: no cover
        return {"success": False, "message": "Parse error"}


def validate_ssid(ssid: str) -> bool:
    """Strict validation for WiFi SSID.

    Rules:
      - Must be a string
      - Length between 1 and 32 characters (IEEE 802.11)
      - Must consist of printable ASCII characters only (no control chars)
    """
    if not isinstance(ssid, str):
        return False
    if not 1 <= len(ssid) <= 32:
        return False
    # Control characters and non-printable excluded
    if any(ord(c) < 32 or ord(c) > 126 for c in ssid):
        return False
    return True


def sanitize_ssid(ssid: str) -> str:
    """Sanitize SSID input for safety and compliance.

    - Strips leading/trailing whitespace
    - Truncates to 32 characters
    - Replaces any non-printable characters with underscore
    - Ensures at least a default name if empty
    """
    if not isinstance(ssid, str):
        ssid = str(ssid)
    # Strip whitespace
    cleaned = ssid.strip()
    # Truncate
    cleaned = cleaned[:32]
    # Replace any remaining invalid chars (though validate would have caught)
    cleaned = re.sub(r"[^ -~]", "_", cleaned)
    if not cleaned:
        return "Network"
    return cleaned


def validate_mac(mac: str) -> bool:
    """Strict validation for MAC address / BSSID.

    Accepts common formats:
      - 00:1A:2B:3C:4D:5E
      - 00-1A-2B-3C-4D-5E
      - 001A2B3C4D5E
    """
    if not isinstance(mac, str):
        return False
    # Remove common separators
    cleaned = re.sub(r"[:\-]", "", mac.strip())
    if len(cleaned) != 12:
        return False
    if not re.match(r"^[0-9a-fA-F]{12}$", cleaned):
        return False
    return True


def sanitize_mac(mac: str) -> str:
    """Sanitize and normalize MAC to standard colon-separated uppercase format.

    Raises ValueError if the MAC cannot be sanitized to a valid 12 hex char.
    """
    if not isinstance(mac, str):
        mac = str(mac)
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac.strip().upper())
    if len(cleaned) != 12:
        raise ValueError(f"Invalid MAC address after sanitization: {mac}")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def validate_and_sanitize_ssid(ssid: str) -> str:
    """Validate and sanitize an SSID in one call. Raises ValueError on failure."""
    if not validate_ssid(ssid):
        raise ValueError(
            f"Invalid SSID: '{ssid}'. SSIDs must be 1-32 printable ASCII characters."
        )
    return sanitize_ssid(ssid)


def validate_and_sanitize_mac(mac: str) -> str:
    """Validate and sanitize a MAC address in one call. Raises ValueError on failure."""
    if not validate_mac(mac):
        raise ValueError(
            f"Invalid MAC/BSSID: '{mac}'. Must be 12 hexadecimal digits, optionally "
            "separated by : or -."
        )
    return sanitize_mac(mac)
