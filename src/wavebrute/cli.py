"""CLI entrypoint for WaveBrute with click commands.

All commands default to simulation_mode=True for safety.
"""

from __future__ import annotations

import os

import click

from .auditor import Auditor
from .ethics import ConsentManager


@click.group(invoke_without_command=True)
@click.pass_context
def main(ctx: click.Context) -> None:
    """WaveBrute: Ethical WiFi auditing toolkit.

    Defaults to safe simulation. Live mode requires consent via --no-simulation.
    """
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@main.command()
@click.option("--interface", default=None, help="Wireless interface to use")
@click.option("--simulation", is_flag=True, default=True, help="Run in safe simulation mode")
def scan(interface: str | None = None, simulation: bool = True) -> None:
    """Scan for WiFi networks."""
    auditor = Auditor(simulation_mode=simulation, interface=interface)
    networks = auditor.scan()
    click.secho("=== DETECTED NETWORKS ===", fg="bright_yellow", bold=True)
    for net in networks:
        ssid = net.get("ssid", "<hidden>")
        sig = net.get("signal", "N/A")
        enc = net.get("encryption", "OPEN")
        click.echo(f"SSID: {ssid} | Signal: {sig} | Encryption: {enc}")
    click.secho(f"\nScanned {len(networks)} network(s). Simulation: {simulation}", fg="bright_green")


@main.command()
@click.argument("ssid", required=False, default="Cafe_Rouge_FreeWiFi")
@click.option("--size", default=1500, type=int, help="Approximate wordlist size")
@click.option("--output", default=None, help="Output filename")
@click.option("--plugin", default=None, help="Load mutator plugin .py file")
def wordlist(ssid: str, size: int, output: str | None, plugin: str | None) -> None:
    """Generate targeted wordlist from SSID."""
    auditor = Auditor(simulation_mode=True)
    if plugin and os.path.exists(plugin):
        auditor.load_mutator_plugin(plugin)
    generator = auditor.wordlist_generator
    words = generator.from_ssid(ssid, size=size)
    if output is None:
        output = f"{ssid.replace(' ', '_')}.txt"
    generator.save(output, words)
    click.echo(f"Generated wordlist with {len(words)} entries -> {output}")


@main.command()
@click.option("--ssid", default="Linksys-5G", help="Target SSID")
@click.option("--max-attempts", default=12000, type=int)
@click.option("--simulation", is_flag=True, default=True)
def attack(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate brute force attack on target SSID."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_attack(ssid, max_attempts=max_attempts)
    if result.get("success"):
        click.secho("!!! CRACK SUCCESSFUL !!!", fg="bright_red", bold=True)
        click.echo(f"Password for {ssid}: {result.get('password')}")
    else:
        click.echo(f"Simulation completed. No crack in {result.get('attempts', max_attempts)} attempts.")


@main.command()
@click.option("--ssid", default="Vulnerable-Router", help="Target SSID")
@click.option("--max-attempts", default=8000, type=int)
@click.option("--simulation", is_flag=True, default=True)
def pmkid(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate PMKID attack (no client needed)."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_pmkid_attack(ssid, max_attempts=max_attempts)
    click.secho("PMKID SIMULATION", fg="magenta")
    click.echo(f"Success: {result.get('success', False)}")
    if result.get("password"):
        click.echo(f"Recovered password: {result['password']}")


@main.command()
@click.option("--ssid", default="IoT-Devices", help="Target SSID")
@click.option("--max-attempts", default=11000, type=int)
@click.option("--simulation", is_flag=True, default=True)
def wps(ssid: str, max_attempts: int, simulation: bool) -> None:
    """Simulate WPS 8-digit PIN brute force."""
    auditor = Auditor(simulation_mode=simulation)
    result = auditor.simulate_wps_attack(ssid, max_attempts=max_attempts)
    click.secho("WPS PIN SIMULATION", fg="yellow")
    if result.get("success"):
        click.secho(f"SUCCESS - PIN: {result.get('pin')}", fg="green")
        click.echo("Recommendation: Disable WPS on your router immediately!")
    else:
        click.echo("No PIN found in allowed attempts (this is good).")


@main.command()
@click.option("--ssid", default=None, help="Target SSID (optional)")
@click.option("--output", default=None, help="Output .22000 path")
def hashcat(ssid: str | None, output: str | None) -> None:
    """Export a simulation hashcat .22000 file."""
    auditor = Auditor(simulation_mode=True)
    path = auditor.export_for_hashcat(ssid, output_path=output)
    click.secho("HASHCAT EXPORT READY", fg="bright_blue")
    click.echo(f"File written to: {path}")
    click.echo("Use: hashcat -m 22000 " + str(path) + " wordlist.txt")


@main.command()
@click.option("--title", default="WaveBrute Ethical Audit", help="Report title")
@click.option("--format", default="pdf", help="Output format (pdf, html, md)")
@click.option("--template", default=None, help="Custom Jinja2 template")
def report(title: str, format: str, template: str | None = None) -> None:
    """Build a PDF/Markdown/HTML report from collected results."""
    auditor = Auditor(simulation_mode=True)
    # populate some results
    auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=2000)
    auditor.simulate_pmkid_attack("IoT-Devices")
    auditor.simulate_wps_attack("IoT-Devices")
    path = auditor.build_report(
        title=title,
        format=format,
        template_path=template,
    )
    click.secho("REPORT GENERATED SUCCESSFULLY", fg="bright_green")
    click.echo(f"Location: {path}")


@main.command()
@click.argument("capfile", type=click.Path(exists=False))
@click.option("--export-hashcat", is_flag=True, default=False, help="Also export to hashcat format")
@click.option("--output", default=None, help="Hashcat output path")
@click.option("--simulation", is_flag=True, default=True)
def handshake(capfile: str, export_hashcat: bool, output: str | None, simulation: bool) -> None:
    """Analyze a capture file (falls back to simulation if missing)."""
    auditor = Auditor(simulation_mode=simulation)
    analysis = auditor.analyze_handshake(capfile)
    click.secho("HANDSHAKE ANALYSIS", fg="bright_yellow")
    click.echo(analysis.get("message", "Analysis complete"))
    click.echo(f"Estimated crack time: {analysis.get('crack_time_estimate', 'unknown')}")
    if export_hashcat:
        hc_out = auditor.export_for_hashcat(
            analysis.get("ssid"), output_path=output
        )
        click.echo(f"Hashcat file: {hc_out}")


@main.command()
@click.argument("ssids", nargs=-1)
@click.option("--max-attempts", default=4000, type=int)
@click.option("--include-pmkid", is_flag=True, default=True)
@click.option("--include-wps", is_flag=True, default=True)
def batch(ssids: tuple[str, ...], max_attempts: int = 4000, include_pmkid: bool = True, include_wps: bool = True) -> None:
    """Perform batch simulation audit on multiple SSIDs."""
    if not ssids:
        ssids = ("Cafe_Rouge_FreeWiFi", "IoT-Devices", "Linksys-5G")
    auditor = Auditor(simulation_mode=True)
    results = auditor.batch_audit(
        list(ssids),
        max_attempts=max_attempts,
        include_pmkid=include_pmkid,
        include_wps=include_wps,
    )
    click.secho(f"BATCH AUDIT COMPLETE — {len(results)} networks", fg="bright_magenta")
    for ssid, data in results.items():
        click.echo(f"{ssid}: {data}")


@main.command()
def ethics() -> None:
    """Display ethics checklist."""
    cm = ConsentManager()
    click.echo(cm.show_checklist())
    click.confirm("I agree to use this tool only for authorized, ethical audits", abort=True)
    click.echo("✅ Ethics consent logged. Thank you for being responsible.")


if __name__ == "__main__":
    main()
