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

from pathlib import Path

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
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def scan(interface: str | None, simulation: bool) -> None:
    """Scan for nearby WiFi networks (simulation by default)."""
    auditor = Auditor(simulation_mode=simulation, interface=interface or "wlan0")
    click.echo(click.style("🔎 Scanning for networks...", fg="yellow", bold=True))
    networks = auditor.scan()
    click.echo(click.style(f"Found {len(networks)} network(s):", fg="green", bold=True))
    for net in networks:
        enc = net.get("encryption", "OPEN")
        sig = net.get("signal", 0)
        bssid = net.get("bssid", "??:??:??:??:??:??")
        click.echo(
            f"  • {click.style(net['ssid'], fg='bright_cyan')} | "
            f"{enc} | signal={sig}dBm | {bssid}"
        )
    click.echo(click.style("Scan complete. Simulation only.", fg="bright_black"))


@main.command()
@click.argument("ssid")
@click.option("--size", default=1500, type=int, help="Approximate wordlist size")
@click.option("--output", "-o", type=click.Path(), default=None, help="Output path")
@click.option("--plugin", type=click.Path(), default=None, help="Path to mutator plugin")
@click.option("--simulation", is_flag=True, default=True)
def wordlist(ssid: str, size: int, output: str | None, plugin: str | None, simulation: bool) -> None:
    """Generate a targeted wordlist (with optional custom mutator plugins)."""
    auditor = Auditor(simulation_mode=simulation)
    if plugin:
        auditor.load_mutator_plugin(str(plugin))
    click.echo(click.style(f"📖 Generating wordlist for '{ssid}'...", fg="yellow", bold=True))
    words = auditor.wordlist_generator.from_ssid(ssid, size=size)
    if output is None:
        output = f"{ssid.lower().replace(' ', '_')}_wordlist.txt"
    auditor.wordlist_generator.save(str(output), words=words)
    click.echo(click.style(f"✅ Saved {len(words)} entries to {output}", fg="green"))


@main.command()
@click.option("--ssid", required=True)
@click.option("--max-attempts", default=10000, type=int)
@click.option("--simulation", is_flag=True, default=True)
def attack(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Run a safe brute-force simulation."""
    auditor = Auditor(simulation_mode=simulation)
    click.echo(click.style(f"⚔️  Simulating attack on {ssid}...", fg="yellow", bold=True))
    result = auditor.simulate_attack(ssid, max_attempts=max_attempts)
    if result["success"]:
        click.echo(click.style("✅ SUCCESS: ", fg="green", bold=True) + f"password = {result['password']}")
    else:
        click.echo(click.style("❌ No crack within attempt limit", fg="red"))
    click.echo(f"Attempts: {result['attempts']} | Duration: {result['duration_seconds']}s")


@main.command()
@click.option("--ssid", required=True)
@click.option("--max-attempts", default=8000, type=int)
@click.option("--simulation", is_flag=True, default=True)
def pmkid(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate a PMKID attack (client-less)."""
    auditor = Auditor(simulation_mode=simulation)
    click.echo(click.style(f"🧩 Simulating PMKID attack on {ssid}...", fg="yellow", bold=True))
    result = auditor.simulate_pmkid_attack(ssid, max_attempts=max_attempts)
    if result["success"]:
        click.echo(click.style("✅ Cracked: ", fg="green") + str(result.get("password")))
    else:
        click.echo(click.style("❌ Not cracked in limit", fg="red"))
    click.echo(result.get("notes", ""))


@main.command()
@click.option("--ssid", required=True)
@click.option("--max-attempts", default=11000, type=int)
@click.option("--simulation", is_flag=True, default=True)
def wps(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate a WPS PIN brute-force attack (8-digit PINs)."""
    auditor = Auditor(simulation_mode=simulation)
    click.echo(click.style(f"📡 Simulating WPS attack on {ssid}...", fg="yellow", bold=True))
    result = auditor.simulate_wps_attack(ssid, max_attempts=max_attempts)
    if result["success"]:
        click.echo(click.style("✅ PIN recovered: ", fg="green") + str(result.get("pin")))
    else:
        click.echo(click.style("❌ No PIN recovered", fg="red"))
    click.echo(result.get("notes", ""))


@main.command()
@click.option("--ssid", default=None)
@click.option("--output", "-o", type=click.Path(), default=None)
@click.option("--simulation", is_flag=True, default=True)
def hashcat(ssid: str | None, output: str | None, simulation: bool) -> None:
    """Export for offline cracking with hashcat."""
    auditor = Auditor(simulation_mode=simulation)
    click.echo(click.style("🔨 Preparing hashcat .22000 file...", fg="yellow", bold=True))
    path = auditor.export_for_hashcat(ssid, str(output) if output else None)
    click.echo(click.style("✅ Ready for hashcat: ", fg="green") + path)


@main.command()
@click.option("--title", default="WaveBrute Ethical Audit Report")
@click.option("--output", "-o", type=click.Path(), default=None)
@click.option("--format", default="pdf", help="pdf, md or html")
@click.option("--simulation", is_flag=True, default=True)
def report(title: str, output: str | None, format: str, simulation: bool) -> None:  # noqa: A002
    """Generate a PDF/Markdown/HTML report (auto-runs simulation if needed)."""
    auditor = Auditor(simulation_mode=simulation)
    if not auditor.get_results():
        click.echo("No prior results - running quick simulation scan...")
        auditor.scan()
        auditor.simulate_attack("Cafe_Rouge_FreeWiFi")
    click.echo(click.style(f"📊 Building {format.upper()} report...", fg="yellow", bold=True))
    path = auditor.build_report(title=title, output_path=str(output) if output else None, format=format)
    click.echo(click.style("✅ Report written: ", fg="green") + path)


@main.command()
@click.argument("capfile", type=click.Path(exists=False))
@click.option("--export-hashcat", is_flag=True, default=False)
@click.option("--output", type=click.Path(), default=None)
@click.option("--simulation", is_flag=True, default=True)
def handshake(capfile: str, export_hashcat: bool, output: str | None, simulation: bool) -> None:
    """Dedicated handshake capture analysis + optional hashcat export."""
    auditor = Auditor(simulation_mode=simulation)
    click.echo(click.style(f"📂 Analyzing capture: {capfile}", fg="yellow", bold=True))
    analysis = auditor.analyze_handshake(capfile)
    click.echo(click.style("Handshake results:", fg="green", bold=True))
    click.echo(f"  Has handshake : {analysis.get('has_handshake', False)}")
    click.echo(f"  Crack estimate: {analysis.get('crack_time_estimate', 'N/A')}")
    click.echo(f"  Simulation    : {analysis.get('simulation', True)}")
    if export_hashcat:
        hc_path = auditor.export_for_hashcat(
            ssid=analysis.get("ssid"), output_path=str(output) if output else None
        )
        click.echo(click.style("✅ Hashcat export: ", fg="green") + hc_path)


@main.command()
@click.argument("ssids", nargs=-1, required=True)
@click.option("--max-attempts", default=4000, type=int)
@click.option("--include-pmkid", is_flag=True, default=True)
@click.option("--simulation", is_flag=True, default=True)
def batch(ssids: tuple[str, ...], max_attempts: int, include_pmkid: bool, simulation: bool) -> None:
    """Batch audit multiple networks (all simulations)."""
    auditor = Auditor(simulation_mode=simulation)
    click.echo(click.style(f"Batch auditing {len(ssids)} network(s)...", fg="yellow", bold=True))
    results = auditor.batch_audit(
        list(ssids),
        max_attempts=max_attempts,
        include_pmkid=include_pmkid,
        include_predictions=True,
    )
    successes = sum(1 for r in results if r.get("success", False))
    click.echo(click.style(f"✅ Batch completed: {len(results)} results, {successes} successes", fg="green"))


@main.command()
def ethics() -> None:
    """Show ethics checklist and consent status."""
    cm = ConsentManager()
    click.echo(click.style("⚖️  Ethics Guard Checklist", fg="bright_magenta", bold=True))
    cm.show_checklist()
    click.echo(click.style("Live actions require explicit consent.", fg="yellow"))


if __name__ == "__main__":
    main()
