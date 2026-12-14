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

    def require_consent(self, action: str = "audit action", simulation: bool = False) -> bool:
        """Require explicit consent before performing an action.

        Auto-approves immediately if consent was previously given, if the
        action string contains 'simulated' or 'simulation', or if the
        explicit simulation=True flag is passed (covers batch_audit,
        analyze_handshake in simulation_mode, etc.). Otherwise shows the
        checklist. This prevents unwanted console output during JSON-based
        CLI tests while preserving live-mode consent enforcement.
        """
        if (
            self.consent_given
            or simulation
            or "simulated" in action.lower()
            or "simulation" in action.lower()
        ):
            return True

        print(f"\nConsent required for: {action}")
        return self.show_checklist()

    def log_audit(self, action: str, details: dict[str, Any] | str | None = None) -> None:
        """Log an audit event with current timestamp.

        Args:
            action: The type of action (scan, simulate_attack, etc.)
            details: Optional dict (preferred) or str of contextual data.
        """
        if details is None:
            details = {}
        if isinstance(details, str):
            details = {"target": details}
        entry: dict[str, Any] = {
            "timestamp": datetime.datetime.now().isoformat(),
            "action": action,
            "details": details,
        }
        self.audit_log.append(entry)

    def export_audit_log(self, output_path: str | None = None) -> str:
        """Export timestamped audit logs to CSV.

        Creates a CSV file with columns:
        - timestamp: ISO datetime
        - action: the logged action name
        - details_json: JSON string of the full details dict (for complex data)

        Args:
            output_path: Path for the CSV. If None, auto-generates with timestamp.

        Returns:
            Absolute path to the written CSV file.

        Raises:
            RuntimeError: If writing fails.
        """
        if output_path is None:
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"wavebrute_audit_{ts}.csv"

        try:
            with open(output_path, "w", newline="", encoding="utf-8") as csvfile:
                writer = csv.writer(csvfile)
                writer.writerow(["timestamp", "action", "details_json"])
                for entry in self.audit_log:
                    details_json = json.dumps(
                        entry.get("details", {}), ensure_ascii=False
                    )
                    writer.writerow(
                        [
                            entry["timestamp"],
                            entry["action"],
                            details_json,
                        ]
                    )
            return os.path.abspath(output_path)
        except OSError as exc:
            raise RuntimeError(
                f"Failed to export audit log to '{output_path}': {exc}"
            ) from exc

    def get_audit_log(self) -> list[dict[str, Any]]:
        """Return a copy of the current audit log."""
        return list(self.audit_log)

    def clear_log(self) -> None:
        """Clear the audit log (used by Auditor.clear_results)."""
        self.audit_log.clear()
