"""Audit log CSV export and analysis demonstration for WaveBrute.

This example shows how the ConsentManager records all actions (scans,
simulations, predictions, reports, etc.) and how Auditor.export_audit_log()
produces a structured CSV. The script then parses the CSV (including the
embedded JSON in the details_json column), computes statistics with
collections.Counter, builds a chronological timeline, and prints a
compliance-oriented summary.

Uses only the standard library for analysis (csv, json, collections,
datetime). Fully consistent with the project's simulation-first,
ethics-first design. The demo cleans up after itself.

Run with: python examples/audit_log_demo.py
"""

import csv
import json
import os
from collections import Counter
from datetime import datetime

from wavebrute import Auditor


def run_demo_audits(auditor: Auditor) -> None:
    """Run a representative set of audit operations to populate the log.

    All operations stay in safe simulation mode and automatically log
    through the ConsentManager.
    """
    print("Running sample audit operations (all in simulation mode)...")
    auditor.scan()
    auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=100)
    auditor.simulate_pmkid_attack("IoT-Devices")
    auditor.simulate_wps_attack("Linksys-5G")
    auditor.predict_passwords("Cafe_Rouge_FreeWiFi", num_predictions=3)
    auditor.build_report(title="Demo Report", format="pdf")
    print("Audit operations completed.\n")


def export_log(auditor: Auditor, output_path: str = "audit_log.csv") -> str:
    """Export the audit log via Auditor and return the written path."""
    path = auditor.export_audit_log(output_path)
    print(f"Audit log exported successfully to: {path}\n")
    return path


def analyze_log(csv_path: str) -> dict:
    """Parse the CSV audit log and return structured analysis.

    Handles the details_json column (JSON-serialized dict) by deserializing
    it. Returns counts, targets, timeline and responsible-use recommendations.
    """
    records = []
    with open(csv_path, newline="", encoding="utf-8") as csvfile:
        reader = csv.DictReader(csvfile)
        for row in reader:
            try:
                details = json.loads(row.get("details_json", "{}"))
            except (json.JSONDecodeError, TypeError):
                details = {}
            records.append(
                {
                    "timestamp": row["timestamp"],
                    "action": row["action"],
                    "target": details.get("target", "N/A"),
                    "simulation": details.get("simulation", True),
                }
            )

    if not records:
        return {"total_actions": 0, "error": "No records found"}

    action_counts = Counter(r["action"] for r in records)
    targets = Counter(r["target"] for r in records if r["target"] != "N/A")
    is_all_simulation = all(bool(r["simulation"]) for r in records)

    # Sort by timestamp for timeline
    sorted_records = sorted(records, key=lambda x: x["timestamp"])
    timeline = [
        {
            "time": datetime.fromisoformat(r["timestamp"]).strftime("%H:%M:%S"),
            "action": r["action"],
            "target": r["target"],
        }
        for r in sorted_records
    ]

    analysis = {
        "total_actions": len(records),
        "action_counts": dict(action_counts),
        "unique_targets": len(targets),
        "targets": dict(targets),
        "all_simulation": is_all_simulation,
        "timeline": timeline[:8],  # limit for readable output
        "summary": (
            f"Performed {len(records)} actions across {len(targets)} targets. "
            f"All operations were simulated: {is_all_simulation}."
        ),
        "recommendation": (
            "Regularly review audit logs to maintain compliance with ethical "
            "guidelines. Consider archiving logs after each engagement."
        ),
    }
    return analysis


def print_analysis(analysis: dict) -> None:
    """Pretty-print the analysis results in a clear, classroom-friendly format."""
    print("=== AUDIT LOG ANALYSIS RESULTS ===")
    print(f"Total actions: {analysis['total_actions']}")
    print(f"All simulation mode: {analysis['all_simulation']}")
    print(f"Unique targets: {analysis['unique_targets']}")

    print("\nAction breakdown:")
    for act, cnt in sorted(analysis["action_counts"].items()):
        print(f"   • {act}: {cnt}")

    print("\nTargets seen:")
    for tgt, cnt in analysis["targets"].items():
        print(f"   • {tgt}: {cnt} action(s)")

    print("\nTimeline (first 5 actions):")
    for item in analysis["timeline"][:5]:
        print(f"  {item['time']} | {item['action']:25} | {item['target']}")

    print("\nSummary:")
    print("  " + analysis["summary"])
    print("\nRecommendation:")
    print("  " + analysis["recommendation"])
    print("\n=== End of Analysis ===")


def main() -> None:
    """Run the full demonstration pipeline."""
    print("WaveBrute — Audit Log CSV Export and Analysis Demo")
    print("=" * 65 + "\n")

    auditor = Auditor(simulation_mode=True)

    run_demo_audits(auditor)
    csv_path = export_log(auditor)

    analysis = analyze_log(csv_path)
    print_analysis(analysis)

    # Cleanup the temporary demo file
    if os.path.exists(csv_path):
        os.remove(csv_path)
        print(f"\nCleaned up temporary file: {csv_path}")

    print("\nDemo completed successfully.")
    print("See the source in examples/audit_log_demo.py for reusable functions.")
    print("This pattern integrates easily into classroom exercises, compliance")
    print("reports, or automated pentest pipelines.")


if __name__ == "__main__":
    main()
