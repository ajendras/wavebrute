"""WaveBrute — Ethical WiFi auditing toolkit.

A loud, neo-brutalist GUI application for responsible wireless security testing.
Supports live scanning (with mandatory consent), safe in-memory simulations,
targeted wordlist generation, handshake analysis, multi-format reporting
(PDF/Markdown/HTML), optional hashcat .22000 export for real offline cracking,
and Android deployment via Buildozer.

All live operations are guarded by an Ethics Guard. Simulation mode is
enabled by default for classrooms and training. The new simulate_pmkid_attack()
and simulate_wps_attack() demonstrate client-less RSN PMKID extraction,
8-digit WPS PIN brute-force, cracking simulation, and direct interoperability
with hashcat and real-world attack vectors (with strong recommendations to
disable WPS).

The plugin system (register_mutator / load_mutator_plugin) lets users extend
wordlist generation with arbitrary Python logic or external .py plugin files.

The tiny on-device password prediction model (TinyPasswordModel) is trained
on a synthetic corpus of common weak passwords and SSID associations and is
bundled directly in the package (pure Python, no extra dependencies, works on
Android). It powers generate_ai_suggestions() and the new predict_passwords()
API.

The GUI now includes a dedicated CaptureScreen that supports capture file
upload (via Kivy FileChooser) and displays handshake analysis results. The
screen gracefully falls back to realistic simulation when the selected file
does not exist.

The new batch_audit() method allows auditing many networks in a single call
(running attack + optional PMKID + WPS + predictions simulations) and aggregates
results for easy one-command reporting.

The ConsentManager now supports exporting a full timestamped audit trail
as CSV (export_audit_log()) for compliance, reporting and classroom use.

**New:** Configurable report templates. Users can supply a custom Jinja2
file via build_report(..., template_path="custom.jinja2", format="html|md").
The template receives a rich context (title, results, date, summary) and can
produce fully branded HTML or Markdown output while the PDF layout remains
a clean ReportLab-based professional document.

**New:** Strict SSID (1-32 printable ASCII chars) and MAC address validation
and sanitization (validate_ssid, sanitize_ssid, validate_mac, sanitize_mac,
validate_and_sanitize_ssid, validate_and_sanitize_mac). These are automatically
enforced by Auditor methods and available directly. Invalid inputs raise
clear ValueErrors.

**Updated:** ConsentManager.require_consent now accepts an optional
simulation: bool = False parameter. When True (or when the action string
contains "simulated"/"simulation"), consent is auto-granted with no output.
This keeps simulation-based CLI tests (including --json) clean and
predictable.

Public API:
    from wavebrute import (
        Auditor, ConsentManager, ReportBuilder, TinyPasswordModel,
        WordlistGenerator, register_mutator, __version__
    )
    from wavebrute.utils import (
        validate_ssid, sanitize_ssid, validate_mac, sanitize_mac,
        validate_and_sanitize_ssid, validate_and_sanitize_mac
    )

    auditor = Auditor(simulation_mode=True)
    auditor.register_mutator(lambda w: [w + "2025"])
    auditor.simulate_pmkid_attack("MyNetwork")
    auditor.simulate_wps_attack("IoT-Devices")
    auditor.export_for_hashcat("MyNetwork")
    model = TinyPasswordModel().train()
    print(model.predict("CafeWiFi", 5))
    auditor.build_report(format="html")  # new: Markdown + HTML supported
    batch = auditor.batch_audit(["Net1", "Net2"], max_attempts=4000)
    auditor.export_audit_log("audit_log.csv")
    # Custom template example
    auditor.build_report(
        title="Custom Audit",
        format="html",
        template_path="examples/custom_report_template.jinja2"
    )
    # New validation usage
    safe_ssid = validate_and_sanitize_ssid(" My Café-Net!")
    # Consent with explicit simulation flag (new)
    cm = ConsentManager()
    print(cm.require_consent("simulated attack on TestNet", simulation=True))
"""

__version__ = "0.1.0"

from .auditor import Auditor
from .ethics import ConsentManager
from .report import ReportBuilder
from .utils import (
    TinyPasswordModel,
    sanitize_mac,
    sanitize_ssid,
    validate_and_sanitize_mac,
    validate_and_sanitize_ssid,
    validate_mac,
    validate_ssid,
)
from .wordlist import WordlistGenerator, register_mutator

__all__ = [
    "Auditor",
    "ConsentManager",
    "ReportBuilder",
    "TinyPasswordModel",
    "WordlistGenerator",
    "__version__",
    "register_mutator",
    "sanitize_mac",
    "sanitize_ssid",
    "validate_and_sanitize_mac",
    "validate_and_sanitize_ssid",
    "validate_mac",
    "validate_ssid",
]
