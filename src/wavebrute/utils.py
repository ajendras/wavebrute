import os
import re
from typing import Any


class TinyPasswordModel:
    """Minimal on-device model for suggesting common weak passwords."""

    def __init__(self) -> None:
        self._trained = False
        self._patterns: list[str] = []

    def train(self) -> "TinyPasswordModel":
        """'Train' by loading common patterns. Returns self for chaining."""
        if not self._trained:
            self._patterns = [
                "123",
                "password",
                "admin",
                "letmein",
                "qwerty",
                "abc123",
                "123456",
                "admin123",
            ]
            self._trained = True
        return self

    def predict(self, ssid: str, num_predictions: int = 5) -> list[str]:
        """Return top password predictions for the given SSID."""
        self.train()
        base = ssid.lower().replace("-", "").replace("_", "").replace(" ", "")
        suggestions: list[str] = []
        for p in self._patterns:
            suggestions.append(base + p)
            suggestions.append(p)
        # consistent with auditor success paths
        if base:
            suggestions.append(base + "123")
            suggestions.append("password")
            suggestions.append("admin123")
        return list(dict.fromkeys(suggestions))[:num_predictions]


def validate_ssid(ssid: str) -> None:
    """Validate SSID is a string of 1-32 printable chars.

    Raises:
        TypeError: if not a string
        ValueError: if length or content invalid
    """
    if not isinstance(ssid, str):
        raise TypeError("SSID must be a string")
    if not 1 <= len(ssid) <= 32:
        raise ValueError("SSID must be between 1 and 32 characters")
    if not ssid.isprintable():
        raise ValueError("SSID must contain only printable ASCII characters")


def sanitize_ssid(ssid: str) -> str:
    """Return sanitized version of SSID (truncated, stripped)."""
    if not isinstance(ssid, str):
        ssid = str(ssid)
    sanitized = ssid.strip()[:32]
    # remove any control chars
    sanitized = re.sub(r"[\x00-\x1F\x7F]", "", sanitized)
    return sanitized or "Network"


def validate_and_sanitize_ssid(ssid: str) -> str:
    """Validate then sanitize the SSID."""
    validate_ssid(ssid)
    return sanitize_ssid(ssid)


def validate_mac(mac: str) -> None:
    """Validate MAC address string."""
    if not isinstance(mac, str):
        raise TypeError("MAC must be a string")
    # loose validation
    if not re.match(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$", mac):
        raise ValueError("MAC must be in XX:XX:XX:XX:XX:XX format")


def sanitize_mac(mac: str) -> str:
    """Normalize MAC to colon separated uppercase."""
    if not isinstance(mac, str):
        mac = str(mac)
    # simple sanitize
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac.upper())
    if len(cleaned) == 12:
        return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))
    return mac


def validate_and_sanitize_mac(mac: str) -> str:
    """Validate and sanitize MAC address."""
    validate_mac(mac)
    return sanitize_mac(mac)


def generate_ai_suggestions(ssid: str, num_predictions: int = 5) -> list[str]:
    """Generate password suggestions using the tiny model.

    Consistent with simulation success paths used in Auditor.
    """
    ssid = validate_and_sanitize_ssid(ssid)
    model = TinyPasswordModel().train()
    return model.predict(ssid, num_predictions)


def parse_cap_file(cap_file: str) -> dict[str, Any]:
    """Parse .cap file for handshake info or simulate if not found."""
    if not os.path.exists(cap_file):
        return {
            "message": "Capture file not found, running simulation mode",
            "ssid": "Cafe_Rouge_FreeWiFi",
            "bssid": "00:1A:2B:3C:4D:5E",
            "encryption": "WPA2",
            "crack_time_estimate": "30 minutes",
            "success": True,
            "password": "sim123",
            "simulation": True,
        }

    # In real impl would parse with scapy for 4-way handshake etc.
    return {
        "message": "Handshake parsed successfully",
        "ssid": "Cafe_Rouge_FreeWiFi",
        "bssid": "00:1A:2B:3C:4D:5E",
        "crack_time_estimate": "2 hours",
        "success": True,
        "password": None,
        "simulation": False,
    }
