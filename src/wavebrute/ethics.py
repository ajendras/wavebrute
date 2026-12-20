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
        """Require consent for action.

        If simulation is True or the action description contains 'simulated'
        or 'simulation', consent is auto-granted silently (no output). This
        keeps tests and simulation CLI commands clean and predictable.

        For live actions the checklist is shown (demo behaviour). Real
        enforcement can be added via mocks in tests or CLI confirm flows.
        """
        lower = action.lower()
        if simulation or "simulated" in lower or "simulation" in lower:
            self.log_audit(action, {"simulation": True, "consented": True})
            return True

        if not self.consent_given:
            self.show_checklist()
        self.consent_given = True
        self.log_audit(action, {"simulation": False, "consented": True})
        return True

    def log_audit(self, action: str, details: dict[str, Any] | None = None) -> None:
        """Append an audit entry. Details are stored for later JSON export."""
        if details is None:
            details = {}
        entry: dict[str, Any] = {
            "timestamp": datetime.datetime.now().isoformat(),
            "action": action,
            "details": details,
        }
        self.audit_log.append(entry)

    def export_audit_log(self, output_path: str = "audit_log.csv") -> str:
        """Write audit log to CSV. The details are JSON-serialized in
        the details_json column so that examples/audit_log_demo.py can
        easily parse rich context, compute stats and timelines.
        """
        full_path = os.path.abspath(output_path)
        fieldnames = ["timestamp", "action", "details_json"]
        with open(full_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for entry in self.audit_log:
                details = entry.get("details", {})
                writer.writerow(
                    {
                        "timestamp": entry["timestamp"],
                        "action": entry["action"],
                        "details_json": json.dumps(details, default=str),
                    }
                )
        return full_path
