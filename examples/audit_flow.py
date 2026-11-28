"""Runnable example of a full WaveBrute audit flow (simulation only)."""

from wavebrute import Auditor


def main() -> None:
    print("=== WaveBrute Full Audit Flow (simulation) ===")
    auditor = Auditor(simulation_mode=True)

    # Register a demo mutator
    def demo_mutator(word: str):
        return [word + "2025", word.upper()]

    auditor.register_mutator(demo_mutator)

    # Scan (simulated)
    networks = auditor.scan()
    print(f"Discovered {len(networks)} networks")

    # Attack simulation
    attack = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=3000)
    print(f"Attack success: {attack['success']} (password: {attack.get('password')})")

    # PMKID simulation
    pmkid = auditor.simulate_pmkid_attack("IoT-Devices")
    print(f"PMKID success: {pmkid['success']}")

    # WPS simulation
    wps = auditor.simulate_wps_attack("IoT-Devices")
    print(f"WPS success: {wps['success']} (PIN: {wps.get('pin')})")

    # Password predictions
    preds = auditor.predict_passwords("Cafe_Rouge_FreeWiFi", num_predictions=5)
    print(f"AI predictions: {preds}")

    # Handshake analysis (new dedicated CLI also available: wavebrute handshake ...)
    analysis = auditor.analyze_handshake("demo.cap")
    print(f"Handshake analysis: {analysis.get('has_handshake')}, est. crack time: {analysis.get('crack_time_estimate')}")

    # Hashcat export
    hc_path = auditor.export_for_hashcat("Cafe_Rouge_FreeWiFi")
    print(f"Hashcat export: {hc_path}")

    # Build report
    report_path = auditor.build_report(title="Demo Audit", format="html")
    print(f"Report generated: {report_path}")

    print("\nAll operations completed safely in simulation mode.")
    print("Try the new CLI command: wavebrute handshake demo.cap --export-hashcat")


if __name__ == "__main__":
    main()
