"""Command line interface for WaveBrute.

Provides loud, neo-brutalist CLI commands for scanning, simulation attacks,
wordlist generation, batch auditing, reporting and more. All simulation
commands support --progress to show live percentage, attack rate and ETA.
"""

import os
import click

from wavebrute import Auditor
from wavebrute.ethics import ConsentManager


@click.group()
@click.version_option(version="0.1.0")
def main() -> None:
    """WaveBrute — Ethical WiFi auditing toolkit.

    Loud neo-brutalist CLI for safe simulations, scanning and reporting.
    Defaults to simulation_mode=True. Use --no-simulation for live actions
    (requires completing the ethics checklist).
    """
    pass


@main.command()
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
@click.option("--interface", default=None, help="Wireless interface (ignored in simulation)")
def scan(simulation: bool, interface: str | None) -> None:
    """Scan for nearby networks (simulation or live)."""
    auditor = Auditor(
        simulation_mode=simulation,
        interface=interface or ("wlan0" if os.name != "nt" else "Wi-Fi"),
    )
    try:
        networks = auditor.scan()
        click.secho("SCAN COMPLETE", fg="bright_yellow", bold=True)
        click.echo(f"Found {len(networks)} network(s)\n")
        for net in networks:
            enc = net.get("encryption", "OPEN")
            sig = net.get("signal", -50)
            click.echo(
                f"  {click.style(net['ssid'], fg='bright_green')} "
                f"| {sig} dBm | {enc}"
            )
    except Exception as exc:  # pragma: no cover
        click.secho(f"ERROR: {exc}", fg="red", bold=True)


@main.command()
@click.argument("ssid")
@click.option("--size", default=1500, type=int, help="Approximate wordlist size")
@click.option("--output", default="wordlist.txt", help="Output file")
@click.option("--plugin", multiple=True, help="Mutator plugin .py file(s)")
@click.option("--simulation", is_flag=True, default=True)
def wordlist(ssid: str, size: int, output: str, plugin: tuple[str, ...], simulation: bool) -> None:
    """Generate a targeted wordlist from an SSID (with optional plugins)."""
    auditor = Auditor(simulation_mode=simulation)
    for p in plugin:
        auditor.load_mutator_plugin(p)
    words = auditor.wordlist_generator.from_ssid(ssid, size=size)
    auditor.wordlist_generator.save(output, words=words)
    click.secho("WORDLIST GENERATED", fg="bright_yellow", bold=True)
    click.echo(f"Wrote {len(words)} entries to {output}")


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=10000, type=int, help="Simulation limit")
@click.option("--simulation", is_flag=True, default=True)
@click.option("--progress", is_flag=True, default=True, help="Show live progress + ETA")
def attack(ssid: str, max_attempts: int, simulation: bool, progress: bool) -> None:
    """Run a safe brute-force simulation (with optional progress)."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_attack(
        ssid, max_attempts=max_attempts, show_progress=progress
    )
    click.secho("ATTACK SIMULATION COMPLETE", fg="bright_yellow", bold=True)
    if result.get("success"):
        click.secho(f"CRACKED: {result.get('password')}", fg="bright_green", bold=True)
    else:
        click.secho("No password found in this simulation run.", fg="yellow")
    click.echo(
        f"Attempts: {result['attempts']} | "
        f"Duration: {result['duration_seconds']}s | "
        f"Rate: {result.get('words_per_second', 0)} att/s"
    )


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=8000, type=int, help="Simulation limit")
@click.option("--simulation", is_flag=True, default=True)
@click.option("--progress", is_flag=True, default=True, help="Show live progress + ETA")
def pmkid(ssid: str, max_attempts: int, simulation: bool, progress: bool) -> None:
    """Simulate a client-less PMKID attack (with optional progress)."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_pmkid_attack(
        ssid, max_attempts=max_attempts, show_progress=progress
    )
    click.secho("PMKID SIMULATION COMPLETE", fg="bright_yellow", bold=True)
    if result.get("success"):
        click.secho(f"CRACKED: {result.get('password')}", fg="bright_green", bold=True)
    else:
        click.secho("No password found in this simulation run.", fg="yellow")
    click.echo(
        f"Attempts: {result['attempts']} | "
        f"Duration: {result['duration_seconds']}s | "
        f"Rate: {result.get('words_per_second', 0)} att/s"
    )


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=11000, type=int, help="Simulation limit")
@click.option("--simulation", is_flag=True, default=True)
@click.option("--progress", is_flag=True, default=True, help="Show live progress + ETA")
def wps(ssid: str, max_attempts: int, simulation: bool, progress: bool) -> None:
    """Simulate WPS PIN brute-force (with optional progress)."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_wps_attack(
        ssid, max_attempts=max_attempts, show_progress=progress
    )
    click.secho("WPS SIMULATION COMPLETE", fg="bright_yellow", bold=True)
    if result.get("success"):
        click.secho(f"CRACKED PIN: {result.get('pin')}", fg="bright_green", bold=True)
    else:
        click.secho("No PIN recovered in this simulation run.", fg="yellow")
    click.echo(
        f"Attempts: {result['attempts']} | "
        f"Duration: {result['duration_seconds']}s | "
        f"Rate: {result.get('words_per_second', 0)} att/s"
    )


@main.command()
@click.option("--ssid", default=None, help="Target SSID (optional)")
@click.option("--output", default=None, help="Output .22000 path")
def hashcat(ssid: str | None, output: str | None) -> None:
    """Export a simulation hashcat .22000 file."""
    auditor = Auditor(simulation_mode=True)
    path = auditor.export_for_hashcat(ssid, output)
    click.secho("HASHCAT EXPORT READY", fg="bright_yellow", bold=True)
    click.echo(f"File written to: {path}")
    click.echo("Run with: hashcat -m 22000 " + os.path.basename(path) + " wordlist.txt")


@main.command()
@click.option("--title", default="WaveBrute Ethical Audit Report")
@click.option(
    "--format",
    default="pdf",
    type=click.Choice(["pdf", "md", "html", "markdown"]),
    help="Report format",
)
@click.option("--template", default=None, help="Custom Jinja2 template")
def report(title: str, format: str, template: str | None) -> None:
    """Build a PDF/Markdown/HTML report from collected results."""
    auditor = Auditor(simulation_mode=True)
    if not auditor.get_results():
        click.echo("No results yet — running quick simulation scan...")
        auditor.scan()
        auditor.simulate_attack("Cafe_Rouge_FreeWiFi", show_progress=False)
    path = auditor.build_report(
        title=title, format=format, template_path=template
    )
    click.secho("REPORT GENERATED", fg="bright_yellow", bold=True)
    click.echo(f"Saved to: {path}")


@main.command()
@click.argument("ssids", nargs=-1, required=True)
@click.option("--max-attempts", default=4000, type=int)
@click.option("--include-pmkid", is_flag=True, default=True)
@click.option("--include-predictions", is_flag=True, default=True)
@click.option("--progress", is_flag=True, default=True, help="Show live progress + ETA")
def batch(
    ssids: tuple[str, ...],
    max_attempts: int,
    include_pmkid: bool,
    include_predictions: bool,
    progress: bool,
) -> None:
    """Run batch simulation audit on multiple networks (with progress)."""
    auditor = Auditor(simulation_mode=True)
    click.secho("BATCH AUDIT STARTED", fg="bright_yellow", bold=True)
    click.echo(f"Targets: {len(ssids)} network(s)\n")
    results = auditor.batch_audit(
        list(ssids),
        max_attempts=max_attempts,
        include_pmkid=include_pmkid,
        include_predictions=include_predictions,
        show_progress=progress,
    )
    successes = sum(1 for r in results if r.get("success", False))
    click.secho(
        f"BATCH COMPLETE — {successes}/{len(results)} successful simulations",
        fg="bright_green",
        bold=True,
    )


@main.command()
@click.argument("capfile", type=click.Path(exists=False))
@click.option("--export-hashcat", is_flag=True, help="Also export .22000")
@click.option("--output", default=None, help="Hashcat output path")
@click.option("--simulation", is_flag=True, default=True)
def handshake(capfile: str, export_hashcat: bool, output: str | None, simulation: bool) -> None:
    """Analyze a capture file (falls back to simulation if missing)."""
    auditor = Auditor(simulation_mode=simulation)
    analysis = auditor.analyze_handshake(capfile)
    click.secho("HANDSHAKE ANALYSIS", fg="bright_yellow", bold=True)
    for key in ("has_handshake", "handshake_type", "crackable", "crack_time_estimate"):
        if key in analysis:
            click.echo(f"  {key.replace('_', ' ').title()}: {analysis[key]}")
    if export_hashcat:
        hpath = auditor.export_for_hashcat(
            analysis.get("ssid"), output or None
        )
        click.echo(f"Hashcat file: {hpath}")
    click.echo(f"\nFull report saved in results. File was: {analysis.get('file')}")


@main.command()
def ethics() -> None:
    """Show the mandatory ethics/consent checklist."""
    cm = ConsentManager()
    cm.show_checklist()
    click.echo("\nUse the Python API or GUI for full consent workflow.")


if __name__ == "__main__":
    main()
