"""Full audit flow example using WaveBrute.

This demonstrates the complete pipeline including loading documented
sample mutator plugins from the new examples/plugins/ directory.

The plugins are loaded via load_mutator_plugin() and are automatically
used by WordlistGenerator, simulate_attack(), simulate_pmkid_attack()
and related methods.

Run with: python examples/audit_flow.py
"""

from wavebrute import Auditor


def main() -> None:
    """Run a complete simulated audit using sample plugins."""
    print("=== WaveBrute Full Audit Flow Example ===")
    print("Loading sample mutator plugins from examples/plugins/\n")

    auditor = Auditor(simulation_mode=True)

    # Load the three documented sample plugins.
    # Each defines a mutator() function that follows the expected
    # signature (str -> list[str]) and is registered automatically.
    auditor.load_mutator_plugin("examples/plugins/leet.py")
    print("✓ Loaded leet.py (leetspeak variations)")

    auditor.load_mutator_plugin("examples/plugins/corporate_rules.py")
    print("✓ Loaded corporate_rules.py (enterprise patterns)")

    auditor.load_mutator_plugin("examples/plugins/seasonal.py")
    print("✓ Loaded seasonal.py (date/season suffixes)\n")

    # Run full pipeline (all operations are safe in-memory simulations)
    networks = auditor.scan()
    print(f"Discovered {len(networks)} networks (simulation mode)")

    attack = auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=4000)
    print(f"Brute-force simulation success: {attack['success']}")
    if attack.get("password"):
        print(f"  Recovered password: {attack['password']}")

    pmkid = auditor.simulate_pmkid_attack("IoT-Devices")
    print(f"PMKID simulation success: {pmkid['success']}")

    wps = auditor.simulate_wps_attack("Linksys-5G")
    print(f"WPS simulation success: {wps['success']} (PIN: {wps.get('pin')})")

    preds = auditor.predict_passwords("NETGEAR_Guest", num_predictions=6)
    print(f"AI model predictions: {preds}")

    hc_path = auditor.export_for_hashcat("Cafe_Rouge_FreeWiFi")
    print(f"Hashcat export written to: {hc_path}")

    report_path = auditor.build_report(
        title="Example Audit with Sample Plugins",
        format="pdf"
    )
    print(f"Professional report written to: {report_path}")

    print("\n=== Audit flow completed successfully ===")
    print("All mutators from examples/plugins/ were used.")
    print("See the individual plugin files for implementation details and")
    print("to use them as templates for your own domain-specific rules.")


if __name__ == "__main__":
    main()
