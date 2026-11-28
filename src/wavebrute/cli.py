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

import click
from pathlib import Path
from typing import Optional

from .auditor import Auditor
from .wordlist import WordlistGenerator
from .report import ReportBuilder
from .utils import generate_ai_suggestions


@click.group()
@click.version_option(version="0.1.0", prog_name="wavebrute")
def main() -> None:
    """WaveBrute — Ethical WiFi auditing toolkit with neo-brutalist GUI."""


@main.command()
@click.option(
    "--interface",
    "-i",
    default="wlan0",
    help="Wireless interface to use (ignored in simulation mode)",
)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def scan(interface: str, simulation: bool) -> None:
    """Scan for nearby WiFi networks (simulation by default)."""
    auditor = Auditor(simulation_mode=simulation, interface=interface)
    click.secho("🔎 SCANNING NETWORKS", fg="bright_yellow", bold=True)
    try:
        networks = auditor.scan()
        click.secho(f"Found {len(networks)} network(s):", fg="bright_green")
        for net in networks:
            click.echo(
                f"  • {click.style(net.get('ssid', '???'), fg='white', bold=True)} "
                f"({net.get('encryption', 'OPEN')}) "
                f"signal:{net.get('signal', 'N/A')} dBm"
            )
        click.secho("Scan logged. Ethics Guard satisfied.", fg="bright_cyan")
    except Exception as exc:
        click.secho(f"Scan failed: {exc}", fg="red")
        raise click.ClickException(str(exc))


@main.command()
@click.argument("ssid")
@click.option("--size", "-s", default=1500, type=int, help="Approximate wordlist size")
@click.option("--output", "-o", default="wordlist.txt", help="Output file")
@click.option("--plugin", default=None, help="Path to mutator plugin .py")
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def wordlist(ssid: str, size: int, output: str, plugin: Optional[str], simulation: bool) -> None:
    """Generate a targeted wordlist for an SSID."""
    auditor = Auditor(simulation_mode=simulation)
    if plugin:
        auditor.load_mutator_plugin(plugin)
    click.secho("📖 GENERATING WORDLIST", fg="bright_yellow", bold=True)
    words = auditor.wordlist_generator.from_ssid(ssid, size=size)
    Path(output).write_text("\n".join(words), encoding="utf-8")
    click.secho(f"Generated {len(words)} words → {output}", fg="bright_green")


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=10000, type=int)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def attack(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Run a safe in-memory brute-force simulation."""
    auditor = Auditor(simulation_mode=simulation)
    click.secho("⚔️  SIMULATED ATTACK", fg="bright_magenta", bold=True)
    result = auditor.simulate_attack(ssid, max_attempts=max_attempts)
    click.secho(f"SSID: {result['ssid']}", fg="white")
    click.secho(f"Success: {result['success']}", fg="bright_green" if result["success"] else "red")
    if result.get("password"):
        click.echo(f"Password: {result['password']}")
    click.echo(f"Attempts: {result['attempts']} ({result['duration_seconds']}s)")
    for rec in result.get("recommendations", []):
        click.echo(f"   ▸ {rec}")


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=8000, type=int)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def pmkid(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate a client-less PMKID attack."""
    auditor = Auditor(simulation_mode=simulation)
    click.secho("🔑 PMKID SIMULATION", fg="bright_magenta", bold=True)
    result = auditor.simulate_pmkid_attack(ssid, max_attempts=max_attempts)
    click.secho(f"Success: {result['success']}", fg="bright_green" if result["success"] else "red")
    if result.get("password"):
        click.echo(f"Password: {result['password']}")
    click.echo(result.get("notes", ""))


@main.command()
@click.option("--ssid", required=True, help="Target SSID")
@click.option("--max-attempts", default=11000, type=int)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def wps(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate WPS PIN brute-force (demonstrates why WPS must be disabled)."""
    auditor = Auditor(simulation_mode=simulation)
    click.secho("🔢 WPS PIN SIMULATION", fg="bright_magenta", bold=True)
    result = auditor.simulate_wps_attack(ssid, max_attempts=max_attempts)
    click.secho(f"Success: {result['success']}", fg="bright_green" if result["success"] else "red")
    if result.get("pin"):
        click.echo(f"PIN: {result['pin']}")
    for rec in result.get("recommendations", []):
        click.echo(f"   ▸ {rec}")


@main.command()
@click.option("--ssid", default=None, help="Target SSID (optional)")
@click.option("--output", "-o", default=None, help="Output .22000 path")
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def hashcat(ssid: Optional[str], output: Optional[str], simulation: bool) -> None:
    """Export simulation data for hashcat offline cracking."""
    auditor = Auditor(simulation_mode=simulation)
    click.secho("🔨 HASHCAT EXPORT", fg="bright_yellow", bold=True)
    path = auditor.export_for_hashcat(ssid=ssid, output_path=output)
    click.secho(f"Hashcat file ready: {path}", fg="bright_green")
    click.echo("Run: hashcat -m 22000 " + Path(path).name + " wordlist.txt")


@main.command()
@click.option("--title", default="WaveBrute Ethical Audit Report")
@click.option("--format", default="pdf", type=click.Choice(["pdf", "md", "html"]))
@click.option("--output", "-o", default=None)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def report(title: str, format: str, output: Optional[str], simulation: bool) -> None:  # noqa: A002
    """Build a professional PDF/Markdown/HTML report from collected results."""
    auditor = Auditor(simulation_mode=simulation)
    click.secho("📊 BUILDING REPORT", fg="bright_yellow", bold=True)
    path = auditor.build_report(title=title, output_path=output, format=format)
    click.secho(f"Report written: {path}", fg="bright_green")


@main.command()
@click.argument("ssids", nargs=-1, required=True)
@click.option("--max-attempts", default=8000, type=int)
@click.option("--include-pmkid", is_flag=True, default=True)
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def batch(ssids: tuple[str, ...], max_attempts: int, include_pmkid: bool, simulation: bool) -> None:
    """Audit multiple networks in one batch (all simulations)."""
    auditor = Auditor(simulation_mode=simulation)
    click.secho("📦 BATCH AUDIT", fg="bright_magenta", bold=True)
    results = auditor.batch_audit(
        list(ssids), max_attempts=max_attempts, include_pmkid=include_pmkid
    )
    click.secho(f"Batch completed with {len(results)} result(s)", fg="bright_green")


@main.command()
@click.argument("capfile", type=click.Path(dir_okay=False))
@click.option("--export-hashcat", "-e", is_flag=True, help="Also export for hashcat (.22000)")
@click.option("--output", "-o", default=None, help="Output path for hashcat export")
@click.option("--simulation", is_flag=True, default=True, help="Safe simulation mode (default)")
def handshake(capfile: str, export_hashcat: bool, output: Optional[str], simulation: bool) -> None:
    """Dedicated command for handshake capture analysis and optional hashcat export.

    Analyzes .cap/.pcap files (falls back to realistic simulation if file missing).
    With --export-hashcat produces a ready-to-use .22000 file with instructions.
    """
    auditor = Auditor(simulation_mode=simulation)
    click.secho("📡 HANDSHAKE CAPTURE ANALYSIS", fg="bright_yellow", bold=True)
    try:
        analysis = auditor.analyze_handshake(str(capfile))
        click.secho(f"File       : {analysis.get('file')}", fg="white")
        click.secho(f"Handshake  : {'YES' if analysis.get('has_handshake') else 'NO'}", fg="bright_green")
        click.secho(f"Type       : {analysis.get('handshake_type', 'N/A')}", fg="white")
        click.secho(f"AP MAC     : {analysis.get('ap_mac', 'N/A')}", fg="white")
        click.secho(f"Client MAC : {analysis.get('client_mac', 'N/A')}", fg="white")
        click.secho(f"Crack est. : {analysis.get('crack_time_estimate', 'N/A')}", fg="bright_cyan")
        if analysis.get("notes"):
            click.echo(click.style(f"Notes: {analysis['notes']}", fg="bright_green"))
        if export_hashcat:
            if output is None:
                stem = Path(capfile).stem
                output = f"{stem}.22000"
            ssid = analysis.get("ssid") or "CapturedNetwork"
            hc_path = auditor.export_for_hashcat(ssid=ssid, output_path=output)
            click.secho(f"✅ Hashcat export written: {hc_path}", fg="bright_yellow", bold=True)
            click.echo("   Use: hashcat -m 22000 " + Path(hc_path).name + " wordlist.txt")
        click.secho(
            "✅ Analysis complete. Only use against networks you own or have explicit permission to test.",
            fg="bright_cyan",
            bold=True,
        )
    except Exception as exc:
        click.secho(f"Analysis failed: {exc}", fg="red")
        raise click.ClickException(str(exc))


if __name__ == "__main__":
    main()
