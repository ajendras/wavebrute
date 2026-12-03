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
from pathlib import Path

from .auditor import Auditor
from .ethics import ConsentManager


@click.group()
@click.version_option(version="0.1.0", prog_name="wavebrute")
def main() -> None:
    """WaveBrute — Ethical WiFi auditing toolkit with neo-brutalist GUI."""


@main.command()
@click.option("--interface", "-i", default=None, help="Wireless interface")
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def scan(interface: str | None, simulation: bool) -> None:
    """Scan for nearby WiFi networks (simulation by default)."""
    auditor = Auditor(simulation_mode=simulation, interface=interface or "wlan0")
    try:
        networks = auditor.scan()
        click.secho(f"Found {len(networks)} network(s)", fg="green", bold=True)
        for net in networks[:5]:
            enc = net.get("encryption", "OPEN")
            sig = net.get("signal", "N/A")
            click.echo(f"  {net['ssid']:25} | {enc:10} | signal={sig}")
        if len(networks) > 5:
            click.echo(f"  ... and {len(networks) - 5} more.")
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"Scan failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.argument("ssid")
@click.option("--size", "-s", default=1500, type=int, help="Wordlist size")
@click.option("--output", "-o", default=None, help="Output file")
@click.option("--plugin", "-p", default=None, help="Path to mutator plugin")
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def wordlist(
    ssid: str, size: int, output: str | None, plugin: str | None, simulation: bool
) -> None:
    """Generate a targeted wordlist for the given SSID."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        if plugin:
            auditor.load_mutator_plugin(plugin)
        generator = auditor.wordlist_generator
        words = generator.from_ssid(ssid, size=size)
        if output:
            generator.save(output, words)
            click.secho(f"Saved {len(words)} words to {output}", fg="green", bold=True)
        else:
            click.secho(f"Generated wordlist for '{ssid}' ({len(words)} entries):", fg="green")
            click.echo("Top 5: " + ", ".join(words[:5]))
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"Wordlist generation failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--ssid", "-s", required=True, help="Target SSID")
@click.option("--max-attempts", "-m", default=10000, type=int)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def attack(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Run a safe brute-force simulation."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        result = auditor.simulate_attack(ssid, max_attempts=max_attempts)
        click.secho(f"Attack simulation on {ssid} complete.", fg="green", bold=True)
        click.echo(f"  Success: {result['success']}")
        if result.get("password"):
            click.secho(f"  Cracked password: {result['password']}", fg="bright_green")
        click.echo(f"  Attempts: {result['attempts']}")
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"Attack simulation failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--ssid", "-s", required=True, help="Target SSID")
@click.option("--max-attempts", "-m", default=8000, type=int)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def pmkid(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate a PMKID attack."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        result = auditor.simulate_pmkid_attack(ssid, max_attempts=max_attempts)
        click.secho("PMKID simulation complete.", fg="green", bold=True)
        click.echo(f"  Success: {result.get('success', False)}")
        if result.get("password"):
            click.echo(f"  Password: {result['password']}")
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"PMKID simulation failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--ssid", "-s", required=True, help="Target SSID")
@click.option("--max-attempts", "-m", default=11000, type=int)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def wps(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate WPS PIN brute force."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        result = auditor.simulate_wps_attack(ssid, max_attempts=max_attempts)
        click.secho("WPS simulation complete.", fg="green", bold=True)
        click.echo(f"  Success: {result.get('success', False)}")
        if result.get("pin"):
            click.echo(f"  PIN: {result['pin']}")
        click.secho("Recommendation: Disable WPS on all routers!", fg="yellow", bold=True)
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"WPS simulation failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--ssid", "-s", default=None, help="Target SSID")
@click.option("--output", "-o", default=None, help="Output .22000 path")
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def hashcat(ssid: str | None, output: str | None, simulation: bool) -> None:
    """Export simulation data for hashcat offline cracking."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        if ssid is None:
            ssid = click.prompt("SSID for hashcat export", default="Cafe_Rouge_FreeWiFi")
        path = auditor.export_for_hashcat(ssid=ssid, output_path=output)
        click.secho(f"Hashcat export successful: {path}", fg="green", bold=True)
        click.echo(f"Tip: hashcat -m 22000 {Path(path).name} wordlist.txt")
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"Hashcat export failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--title", "-t", default="WaveBrute Ethical Audit Report")
@click.option("--format", "-f", default="pdf", help="pdf, md or html")
@click.option("--output", "-o", default=None)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def report(title: str, format: str, output: str | None, simulation: bool) -> None:
    """Build a professional PDF/Markdown/HTML report from collected results."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        path = auditor.build_report(title=title, format=format, output_path=output)
        click.secho(f"Report generated successfully: {path}", fg="green", bold=True)
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"Report generation failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.argument("capfile", type=click.Path(exists=False))
@click.option("--export-hashcat", is_flag=True, default=False, help="Also export for hashcat")
@click.option("--output", "-o", default=None, help="Output path for hashcat export")
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def handshake(capfile: str, export_hashcat: bool, output: str | None, simulation: bool) -> None:
    """Dedicated command for handshake capture analysis and optional hashcat export.

    Uses simulation fallback if the capfile does not exist (great for demos).
    """
    auditor = Auditor(simulation_mode=simulation)
    try:
        click.secho(f"Starting handshake analysis for {capfile}...", fg="blue", bold=True)
        analysis = auditor.analyze_handshake(str(capfile))
        click.secho("✅ Analysis Results:", fg="green", bold=True)
        click.echo(f"  Handshake present : {analysis.get('has_handshake', False)}")
        click.echo(f"  Type              : {analysis.get('handshake_type', 'N/A')}")
        click.echo(f"  Crack estimate    : {analysis.get('crack_time_estimate', 'N/A')}")
        click.echo(f"  Simulation        : {analysis.get('simulation', True)}")
        if export_hashcat:
            ssid_for_export = analysis.get("ssid") or click.prompt(
                "SSID to use for hashcat file", default="TargetNetwork"
            )
            hc_out = auditor.export_for_hashcat(
                ssid=ssid_for_export, output_path=output
            )
            click.secho(f"✅ Hashcat file created at {hc_out}", fg="green", bold=True)
        click.secho("Review the recommendations in the full report.", fg="bright_green")
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"Analysis failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.argument("ssids", nargs=-1, required=True)
@click.option("--max-attempts", "-m", default=8000, type=int)
@click.option("--include-pmkid", is_flag=True, default=True)
@click.option("--include-predictions", is_flag=True, default=True)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def batch(
    ssids: tuple[str, ...],
    max_attempts: int,
    include_pmkid: bool,
    include_predictions: bool,
    simulation: bool,
) -> None:
    """Run batch audit on multiple SSIDs (all simulations)."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        results = auditor.batch_audit(
            list(ssids),
            max_attempts=max_attempts,
            include_pmkid=include_pmkid,
            include_predictions=include_predictions,
        )
        click.secho(f"Batch audit completed for {len(ssids)} network(s).", fg="green", bold=True)
        click.echo(f"Total results: {len(results)}")
        successes = sum(1 for r in results if r.get("success", False))
        click.echo(f"Successful simulations: {successes}")
    except (ValueError, PermissionError, RuntimeError, OSError, FileNotFoundError) as exc:
        click.secho(f"Batch audit failed: {exc}", fg="red")
        raise click.ClickException(str(exc)) from exc


@main.command()
def ethics() -> None:
    """Show the ethics checklist."""
    cm = ConsentManager()
    cm.show_checklist()
    click.echo("\nEthics checklist displayed. Always obtain consent before live audits.")


if __name__ == "__main__":
    main()
