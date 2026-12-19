"""CLI entrypoint for WaveBrute with click commands.

All commands default to simulation_mode=True for safety.
All commands now support --json for structured machine-readable output.
"""

from __future__ import annotations

import json
import os

import click

from .auditor import Auditor
from .ethics import ConsentManager


@click.group(invoke_without_command=True)
@click.pass_context
def main(ctx: click.Context) -> None:
    """WaveBrute: Ethical WiFi auditing toolkit.

    Defaults to safe simulation. Live mode requires consent via --no-simulation.
    All subcommands support the --json flag for structured machine-readable output.
    """
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@main.command()
@click.option("--interface", default=None, help="Wireless interface to use")
@click.option("--simulation/--no-simulation", default=True, help="Run in safe simulation mode")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def scan(interface: str | None = None, simulation: bool = True, json_output: bool = False) -> None:
    """Scan for WiFi networks."""
    auditor = Auditor(simulation_mode=simulation, interface=interface or "wlan0")
    networks = auditor.scan()
    if json_output:
        data = {
            "command": "scan",
            "success": True,
            "networks": networks,
            "count": len(networks),
            "simulation": simulation,
            "interface": interface,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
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
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def wordlist(ssid: str = "Cafe_Rouge_FreeWiFi", size: int = 1500, output: str | None = None, plugin: str | None = None, json_output: bool = False) -> None:
    """Generate targeted wordlist from SSID."""
    auditor = Auditor(simulation_mode=True)
    if plugin and os.path.exists(plugin):
        auditor.load_mutator_plugin(plugin)
    try:
        safe_ssid = auditor._sanitize_ssid(ssid)  # pylint: disable=protected-access
        generator = auditor.wordlist_generator
        words = generator.from_ssid(safe_ssid, size=size)
        if output is None:
            output = f"{safe_ssid.replace(' ', '_')}.txt"
        generator.save(output, words)
    except ValueError as err:
        if json_output:
            data = {
                "command": "wordlist",
                "success": False,
                "ssid": ssid,
                "error": str(err),
            }
            click.echo(json.dumps(data, indent=2, default=str))
            return
        click.secho(f"Validation error: {err}", fg="red", err=True)
        return
    if json_output:
        data = {
            "command": "wordlist",
            "success": True,
            "ssid": safe_ssid,
            "size": size,
            "words_generated": len(words),
            "output_file": output,
            "plugin": plugin,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    click.echo(f"Generated wordlist with {len(words)} entries -> {output}")


@main.command()
@click.option("--ssid", default="Linksys-5G", help="Target SSID")
@click.option("--max-attempts", default=12000, type=int)
@click.option("--simulation/--no-simulation", default=True, help="Run in safe simulation mode")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def attack(ssid: str = "Linksys-5G", max_attempts: int = 12000, simulation: bool = True, json_output: bool = False) -> None:
    """Simulate brute force attack on target SSID."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        result = auditor.simulate_attack(ssid, max_attempts=max_attempts)
    except ValueError as err:
        if json_output:
            data = {
                "command": "attack",
                "success": False,
                "ssid": ssid,
                "error": str(err),
            }
            click.echo(json.dumps(data, indent=2, default=str))
            return
        click.secho(f"Validation error: {err}", fg="red", err=True)
        return
    if json_output:
        data = {
            "command": "attack",
            "success": result.get("success", False),
            "ssid": ssid,
            "simulation": simulation,
            "result": result,
            "max_attempts": max_attempts,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    if result.get("success"):
        click.secho("!!! CRACK SUCCESSFUL !!!", fg="bright_red", bold=True)
        click.echo(f"Password for {ssid}: {result.get('password')}")
    else:
        click.echo(f"Simulation completed. No crack in {result.get('attempts', max_attempts)} attempts.")


@main.command()
@click.option("--ssid", default="Vulnerable-Router", help="Target SSID")
@click.option("--max-attempts", default=8000, type=int)
@click.option("--simulation/--no-simulation", default=True, help="Run in safe simulation mode")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def pmkid(ssid: str = "Vulnerable-Router", max_attempts: int = 8000, simulation: bool = True, json_output: bool = False) -> None:
    """Simulate PMKID attack (no client needed)."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        result = auditor.simulate_pmkid_attack(ssid, max_attempts=max_attempts)
    except ValueError as err:
        if json_output:
            data = {
                "command": "pmkid",
                "success": False,
                "ssid": ssid,
                "error": str(err),
            }
            click.echo(json.dumps(data, indent=2, default=str))
            return
        click.secho(f"Validation error: {err}", fg="red", err=True)
        return
    if json_output:
        data = {
            "command": "pmkid",
            "success": result.get("success", False),
            "ssid": ssid,
            "simulation": simulation,
            "result": result,
            "max_attempts": max_attempts,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    click.secho("PMKID SIMULATION", fg="magenta")
    click.echo(f"Success: {result.get('success', False)}")
    if result.get("password"):
        click.echo(f"Recovered password: {result['password']}")


@main.command()
@click.option("--ssid", default="IoT-Devices", help="Target SSID")
@click.option("--max-attempts", default=11000, type=int)
@click.option("--simulation/--no-simulation", default=True, help="Run in safe simulation mode")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def wps(ssid: str = "IoT-Devices", max_attempts: int = 11000, simulation: bool = True, json_output: bool = False) -> None:
    """Simulate WPS 8-digit PIN brute force."""
    auditor = Auditor(simulation_mode=simulation)
    try:
        result = auditor.simulate_wps_attack(ssid, max_attempts=max_attempts)
    except ValueError as err:
        if json_output:
            data = {
                "command": "wps",
                "success": False,
                "ssid": ssid,
                "error": str(err),
            }
            click.echo(json.dumps(data, indent=2, default=str))
            return
        click.secho(f"Validation error: {err}", fg="red", err=True)
        return
    if json_output:
        data = {
            "command": "wps",
            "success": result.get("success", False),
            "ssid": ssid,
            "simulation": simulation,
            "result": result,
            "max_attempts": max_attempts,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    click.secho("WPS PIN SIMULATION", fg="yellow")
    if result.get("success"):
        click.secho(f"SUCCESS - PIN: {result.get('pin')}", fg="green")
        click.echo("Recommendation: Disable WPS on your router immediately!")
    else:
        click.echo("No PIN found in allowed attempts (this is good).")


@main.command()
@click.option("--ssid", default=None, help="Target SSID (optional)")
@click.option("--output", default=None, help="Output .22000 path")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def hashcat(ssid: str | None = None, output: str | None = None, json_output: bool = False) -> None:
    """Export a simulation hashcat .22000 file."""
    if ssid is None:
        ssid = "Cafe_Rouge_FreeWiFi"
    auditor = Auditor(simulation_mode=True)
    try:
        path = auditor.export_for_hashcat(ssid, output_path=output)
    except ValueError as err:
        if json_output:
            data = {
                "command": "hashcat",
                "success": False,
                "ssid": ssid,
                "error": str(err),
            }
            click.echo(json.dumps(data, indent=2, default=str))
            return
        click.secho(f"Validation error: {err}", fg="red", err=True)
        return
    if json_output:
        data = {
            "command": "hashcat",
            "success": True,
            "ssid": ssid,
            "output_file": path,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    click.secho("HASHCAT EXPORT READY", fg="bright_blue")
    click.echo(f"File written to: {path}")
    click.echo("Use: hashcat -m 22000 " + str(path) + " wordlist.txt")


@main.command()
@click.option("--title", default="WaveBrute Ethical Audit", help="Report title")
@click.option("--format", default="pdf", help="Output format (pdf, html, md)")
@click.option("--template", default=None, help="Custom Jinja2 template")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def report(title: str = "WaveBrute Ethical Audit", format: str = "pdf", template: str | None = None, json_output: bool = False) -> None:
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
    if json_output:
        data = {
            "command": "report",
            "success": True,
            "title": title,
            "format": format,
            "output_path": path,
            "template": template,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    click.secho("REPORT GENERATED SUCCESSFULLY", fg="bright_green")
    click.echo(f"Location: {path}")


@main.command()
@click.argument("capfile", type=click.Path(exists=False))
@click.option("--export-hashcat", is_flag=True, default=False, help="Also export to hashcat format")
@click.option("--output", default=None, help="Hashcat output path")
@click.option("--simulation/--no-simulation", default=True, help="Run in safe simulation mode")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def handshake(capfile: str, export_hashcat: bool = False, output: str | None = None, simulation: bool = True, json_output: bool = False) -> None:
    """Analyze a capture file (falls back to simulation if missing)."""
    auditor = Auditor(simulation_mode=simulation)
    analysis = auditor.analyze_handshake(capfile)
    hc_out = None
    if export_hashcat:
        hc_out = auditor.export_for_hashcat(
            analysis.get("ssid", "unknown"), output_path=output
        )
    if json_output:
        data = {
            "command": "handshake",
            "success": True,
            "capfile": capfile,
            "simulation": simulation,
            "analysis": analysis,
            "hashcat_file": hc_out,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    click.secho("HANDSHAKE ANALYSIS", fg="bright_yellow")
    click.echo(analysis.get("message", "Analysis complete"))
    click.echo(f"Estimated crack time: {analysis.get('crack_time_estimate', 'unknown')}")
    if export_hashcat:
        click.echo(f"Hashcat file: {hc_out}")


@main.command()
@click.argument("ssids", nargs=-1)
@click.option("--max-attempts", default=4000, type=int)
@click.option('--include-pmkid/--no-include-pmkid', default=True, help="Include PMKID simulation")
@click.option('--include-predictions/--no-include-predictions', default=True, help="Include AI predictions")
@click.option('--include-wps/--no-include-wps', default=True, help="Include WPS PIN simulation")
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def batch(ssids: tuple[str, ...], max_attempts: int = 4000, include_pmkid: bool = True, include_predictions: bool = True, include_wps: bool = True, json_output: bool = False) -> None:
    """Perform batch simulation audit on multiple SSIDs.

    All components (attack, PMKID, predictions, WPS) are controllable via
    flags. Defaults to running everything. JSON output includes the full
    structured results.
    """
    if not ssids:
        ssids = ("Cafe_Rouge_FreeWiFi", "IoT-Devices", "Linksys-5G")
    auditor = Auditor(simulation_mode=True)
    try:
        results = auditor.batch_audit(
            list(ssids),
            max_attempts=max_attempts,
            include_pmkid=include_pmkid,
            include_predictions=include_predictions,
            include_wps=include_wps,
        )
    except ValueError as err:
        if json_output:
            data = {
                "command": "batch",
                "success": False,
                "ssids": list(ssids),
                "error": str(err),
            }
            click.echo(json.dumps(data, indent=2, default=str))
            return
        click.secho(f"Validation error: {err}", fg="red", err=True)
        return
    if json_output:
        data = {
            "command": "batch",
            "success": True,
            "ssids": list(ssids),
            "results": results,
            "max_attempts": max_attempts,
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    click.secho(f"BATCH AUDIT COMPLETE — {len(results)} networks", fg="bright_magenta")
    for ssid, data in results.items():
        click.echo(f"{ssid}: {data}")


@main.command()
@click.option("--json", "json_output", is_flag=True, default=False, help="Output structured machine-readable JSON")
def ethics(json_output: bool = False) -> None:
    """Display ethics checklist."""
    cm = ConsentManager()
    if json_output:
        data = {
            "command": "ethics",
            "success": True,
            "checklist": [
                "I have explicit written permission to test this network.",
                "This is for educational, authorized pentest or research purposes.",
                "I will delete all data after the engagement.",
                "I understand that live attacks can disrupt networks."
            ],
            "message": "Ethics consent logged. Thank you for being responsible."
        }
        click.echo(json.dumps(data, indent=2, default=str))
        return
    cm.show_checklist()
    click.confirm("I agree to use this tool only for authorized, ethical audits", abort=True)
    click.echo("✅ Ethics consent logged. Thank you for being responsible.")


if __name__ == "__main__":
    main()
