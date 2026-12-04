"""CLI entrypoint for WaveBrute.

The ``wavebrute`` command provides subcommands that mirror the
core library functionality. Every command defaults to simulation_mode=True
for safety. Use --no-simulation only after completing the ethics checklist.

All commands respect ConsentManager, perform strict validation, and output
loud, clear neo-brutalist-styled text (colours via click.style).

Examples:
    wavebrute scan --simulation
    wavebrute wordlist "MyNetwork" --size 2000 --output custom.txt
    wavebrute attack --ssid "Cafe_Rouge_FreeWiFi"
    wavebrute pmkid --ssid "Vulnerable-Router"
    wavebrute wps --ssid "IoT-Devices"
    wavebrute hashcat --ssid "TargetNet"
    wavebrute report --title "My Audit" --format html
    wavebrute handshake handshake.cap --export-hashcat
"""

from __future__ import annotations

import click

from .auditor import Auditor
from .ethics import ConsentManager


@click.group()
@click.version_option(version="0.1.0", prog_name="wavebrute")
def main() -> None:
    """WaveBrute — Ethical WiFi auditing toolkit with neo-brutalist GUI."""
    click.echo(click.style("WAVEBRUTE", fg="bright_magenta", bold=True))
    click.echo(click.style("Ethical WiFi auditing toolkit", fg="yellow"))


@main.command()
@click.option("--interface", "-i", default=None, help="Wireless interface")
@click.option("--simulation", is_flag=True, default=True)
def scan(interface: str | None, simulation: bool) -> None:
    """Scan for nearby WiFi networks (defaults to safe simulation)."""
    auditor = Auditor(simulation_mode=simulation, interface=interface or "wlan0")
    networks = auditor.scan(interface)
    click.echo(click.style(f"Found {len(networks)} networks:", fg="green", bold=True))
    for net in networks[:10]:  # limit output for clarity
        ssid = net.get("ssid", "Unknown")
        enc = net.get("encryption", "OPEN")
        sig = net.get("signal", -50)
        click.echo(f"  • {ssid} | {enc} | signal={sig}dBm")


@main.command()
@click.argument("ssid")
@click.option("--size", default=1500, help="Approximate wordlist size")
@click.option("--output", "-o", default=None, help="Output file path")
@click.option("--plugin", default=None, help="Path to .py mutator plugin")
@click.option("--simulation", is_flag=True, default=True)
def wordlist(
    ssid: str, size: int, output: str | None, plugin: str | None, simulation: bool
) -> None:
    """Generate a targeted wordlist from SSID (with optional plugin)."""
    auditor = Auditor(simulation_mode=simulation)
    if plugin:
        auditor.load_mutator_plugin(plugin)
    words = auditor.wordlist_generator.from_ssid(ssid, size=size)
    if output is None:
        output = f"{ssid.lower().replace(' ', '_')}_wordlist.txt"
    auditor.wordlist_generator.save(output, words=words)
    click.echo(
        click.style(f"Generated {len(words)} entries → {output}", fg="green", bold=True)
    )


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=10000, help="Simulation limit")
@click.option("--simulation", is_flag=True, default=True)
def attack(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Run safe in-memory brute-force simulation."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_attack(ssid, max_attempts=max_attempts)
    if result.get("success"):
        click.echo(
            click.style(
                f"CRACKED {ssid} → {result.get('password')}", fg="bright_green", bold=True
            )
        )
    else:
        click.echo(click.style(f"No crack in {result.get('attempts')} attempts", fg="yellow"))


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=8000, help="Simulation limit")
@click.option("--simulation", is_flag=True, default=True)
def pmkid(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate a client-less PMKID attack."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_pmkid_attack(ssid, max_attempts=max_attempts)
    status = "CRACKED" if result.get("success") else "no crack"
    click.echo(
        click.style(f"PMKID {status} on {ssid}", fg="bright_green" if result.get("success") else "yellow")
    )


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=11000, help="Simulation limit")
@click.option("--simulation", is_flag=True, default=True)
def wps(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate WPS PIN brute-force (demonstrates why WPS must be disabled)."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_wps_attack(ssid, max_attempts=max_attempts)
    if result.get("success") and result.get("pin"):
        click.echo(click.style(f"WPS PIN recovered: {result['pin']}", fg="bright_green", bold=True))
    else:
        click.echo(click.style("WPS simulation completed (no PIN recovered this run)", fg="yellow"))


@main.command()
@click.option("--ssid", default=None, help="Target SSID")
@click.option("--output", "-o", default=None, help="Output .22000 path")
@click.option("--simulation", is_flag=True, default=True)
def hashcat(ssid: str | None, output: str | None, simulation: bool) -> None:
    """Export simulation data for offline hashcat cracking."""
    auditor = Auditor(simulation_mode=simulation)
    path = auditor.export_for_hashcat(ssid, output)
    click.echo(click.style(f"Hashcat file ready: {path}", fg="green", bold=True))


@main.command()
@click.option("--title", default="WaveBrute Ethical Audit Report", help="Report title")
@click.option("--output", default=None, help="Output path")
@click.option("--format", default="pdf", help="pdf, md or html")
@click.option("--simulation", is_flag=True, default=True)
def report(title: str, output: str | None, format: str, simulation: bool) -> None:
    """Generate a PDF/Markdown/HTML report (auto-runs simulation if needed)."""
    auditor = Auditor(simulation_mode=simulation)
    path = auditor.build_report(title=title, output_path=output, format=format)
    click.echo(click.style(f"Report written to: {path}", fg="bright_green", bold=True))


@main.command()
@click.argument("ssids", nargs=-1, required=True)
@click.option("--max-attempts", default=4000)
@click.option("--simulation", is_flag=True, default=True)
def batch(ssids: tuple[str, ...], max_attempts: int, simulation: bool) -> None:
    """Run batch simulation audit across multiple networks."""
    auditor = Auditor(simulation_mode=simulation)
    results = auditor.batch_audit(list(ssids), max_attempts=max_attempts)
    click.echo(
        click.style(f"Batch audit completed — {len(results)} simulation results", fg="green", bold=True)
    )


@main.command()
@click.argument("capfile")
@click.option("--export-hashcat", is_flag=True, default=False)
@click.option("--output", default=None)
@click.option("--simulation", is_flag=True, default=True)
def handshake(capfile: str, export_hashcat: bool, output: str | None, simulation: bool) -> None:
    """Analyze a capture file (falls back to simulation if file missing)."""
    auditor = Auditor(simulation_mode=simulation)
    analysis = auditor.analyze_handshake(capfile)
    click.echo(click.style("Handshake analysis complete", fg="blue", bold=True))
    click.echo(f"  Has handshake : {analysis.get('has_handshake', False)}")
    click.echo(f"  Crack estimate: {analysis.get('crack_time_estimate', 'N/A')}")
    if export_hashcat:
        hc_path = auditor.export_for_hashcat(
            ssid=analysis.get("ssid"), output_path=output
        )
        click.echo(click.style(f"Hashcat export: {hc_path}", fg="green"))


@main.command()
def ethics() -> None:
    """Display the mandatory ethics & consent checklist."""
    cm = ConsentManager()
    cm.show_checklist()
    click.echo(click.style("Ethics checklist shown — complete before any live action.", fg="yellow"))


if __name__ == "__main__":
    main()
