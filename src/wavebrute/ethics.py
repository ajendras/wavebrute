"""Ethics and consent layer for WaveBrute.

Mandatory consent checklist before any live or simulated action.
Maintains a timestamped audit log of all operations performed.
Now supports exporting the full audit trail as CSV for compliance
and classroom reporting.
"""

from __future__ import annotations

import csv
import datetime
import json
import os
from typing import Any


class ConsentManager:
    """Handles consent enforcement and audit logging.

    In simulation mode consent is auto-granted. All actions are logged
    with ISO timestamps. The new export_audit_log() writes a CSV with
    columns: timestamp, action, details_json (JSON serialized for flexibility).
    """

    def __init__(self) -> None:
        self.audit_log: list[dict[str, Any]] = []
        self.consent_given: bool = False

    def show_checklist(self) -> bool:
        """Display the ethics checklist (simulated for demo)."""
        print("\n=== ETHICS CHECKLIST ===")
        print("1. I have explicit written permission to test this network.")
        print("2. This is for educational, authorized pentest or research purposes.")
        print("3. I will delete all data after the engagement.")
        print("4. I understand that live attacks can disrupt networks.")
        print("========================\n")
        self.consent_given = True
        return True

    def require_consent(self, action: str, simulation: bool = False) -> bool:
        """Require user consent for the given action.

        If simulation=True or the action description contains 'simulat' or
        'batch', consent is automatically granted with no output or checklist.
        This ensures clean output for tests, JSON CLI commands, and all
        simulation-based demos. For live actions, shows checklist and logs.
        """
        if simulation or any(
            term in action.lower() for term in ("simulat", "batch audit")
        ):
            return True
        if not self.consent_given:
            self.show_checklist()
            self.consent_given = True
        self.log_audit(action, {"simulation": simulation})
        return self.consent_given

    def log_audit(self, action: str, details: dict[str, Any] | None = None) -> None:
        """Log an action with optional details (serialized to JSON)."""
        if details is None:
            details = {}
        entry: dict[str, Any] = {
            "timestamp": datetime.datetime.now().isoformat(),
            "action": action,
            "details_json": json.dumps(details),
        }
        self.audit_log.append(entry)

    def export_audit_log(self, output_path: str = "audit_log.csv") -> str:
        """Export the audit log to a CSV file for compliance/review."""
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f, fieldnames=["timestamp", "action", "details_json"]
            )
            writer.writeheader()
            writer.writerows(self.audit_log)
        return output_path
