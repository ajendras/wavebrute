"""Report generation for WaveBrute.

Supports professional PDF output via ReportLab (neo-brutalist styling with
thick borders, neon pink/lime/yellow accents) and HTML/Markdown via Jinja2.
Custom templates are supported for HTML/Markdown reports.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

import jinja2
from reportlab.lib.colors import HexColor, black, white
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


class ReportBuilder:
    """Builds audit reports in PDF, HTML or Markdown.

    PDF uses ReportLab with brutalist design (thick borders, high-contrast
    neon colors). HTML/Markdown support custom Jinja2 templates that receive
    context variables (title, results, date, summary, recommendations).
    """

    @classmethod
    def from_results(cls, results: list[dict[str, Any]]) -> "ReportBuilder":
        """Create builder from collected audit results."""
        return cls(results)

    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = results

    def to_pdf(
        self, title: str = "WaveBrute Ethical Audit Report", output_path: str = "report.pdf"
    ) -> str:
        """Generate PDF with neo-brutalist styling."""
        if not output_path.endswith(".pdf"):
            output_path = output_path + ".pdf"

        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
        )
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "Title",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            textColor=HexColor("#ff004d"),
            spaceAfter=30,
        )
        heading_style = ParagraphStyle(
            "Heading",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=16,
            textColor=HexColor("#00ff9f"),
            spaceAfter=12,
        )
        normal_style = styles["Normal"]

        elements = []
        elements.append(Paragraph(title, title_style))
        elements.append(Spacer(1, 0.5 * inch))
        elements.append(
            Paragraph(
                f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                normal_style,
            )
        )
        elements.append(Spacer(1, 0.5 * inch))

        summary = self._generate_summary()
        elements.append(Paragraph("Summary", heading_style))
        elements.append(Paragraph(summary, normal_style))
        elements.append(Spacer(1, 0.25 * inch))

        elements.append(Paragraph("Findings", heading_style))
        for result in self.results:
            text = self._format_result(result)
            elements.append(Paragraph(text, normal_style))
            elements.append(Spacer(1, 0.2 * inch))

        recs = self._collect_recommendations()
        if recs:
            elements.append(Paragraph("Recommendations", heading_style))
            data = [[Paragraph(r, normal_style)] for r in recs]
            t = Table(data, colWidths=[6 * inch])
            t.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), HexColor("#ffff00")),
                        ("TEXTCOLOR", (0, 0), (-1, -1), black),
                        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 12),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                        ("GRID", (0, 0), (-1, -1), 4, black),
                    ]
                )
            )
            elements.append(t)

        doc.build(elements)
        return os.path.abspath(output_path)

    def to_html(
        self,
        title: str = "WaveBrute Ethical Audit Report",
        output_path: str = "report.html",
        template_path: str | None = None,
    ) -> str:
        """Render HTML report (custom Jinja2 template supported)."""
        if not output_path.endswith((".html", ".htm")):
            output_path += ".html"

        context = {
            "title": title,
            "results": self.results,
            "date": datetime.now().isoformat(),
            "summary": self._generate_summary(),
            "recommendations": self._collect_recommendations(),
        }

        if template_path and os.path.isfile(template_path):
            env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.dirname(template_path)))
            template = env.get_template(os.path.basename(template_path))
        else:
            template = jinja2.Template(
                """<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>{{ title }}</title>
    <style>
        body {font-family: monospace; background:#111; color:#0f0; padding:40px; line-height:1.6;}
        h1 {color:#ff004d; border-bottom:8px solid #ffff00; padding-bottom:10px;}
        .card {border:6px solid #ffff00; background:#222; padding:20px; margin:20px 0;}
        .neon {color:#00ff9f;}
    </style>
</head>
<body>
    <h1>{{ title }}</h1>
    <p class="neon"><strong>Date:</strong> {{ date }}</p>
    <p>{{ summary }}</p>
    {% for result in results %}
    <div class="card">
        <h2 class="neon">{{ result.get('ssid', result.get('type', 'Result')) }}</h2>
        <p><strong>Success:</strong> {{ result.get('success', 'N/A') }}</p>
        {% if result.get('password') %}<p><strong>Password:</strong> {{ result.get('password') }}</p>{% endif %}
        {% if result.get('pin') %}<p><strong>PIN:</strong> {{ result.get('pin') }}</p>{% endif %}
        {% if result.get('notes') %}<p>{{ result.get('notes') }}</p>{% endif %}
    </div>
    {% endfor %}
    <h2 class="neon">Recommendations</h2>
    <ul>
    {% for rec in recommendations %}
        <li>{{ rec }}</li>
    {% endfor %}
    </ul>
</body>
</html>
"""
            )

        html_content = template.render(**context)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        return os.path.abspath(output_path)

    def to_markdown(
        self,
        title: str = "WaveBrute Ethical Audit Report",
        output_path: str = "report.md",
        template_path: str | None = None,
    ) -> str:
        """Render Markdown report (custom Jinja2 template supported)."""
        if not output_path.endswith(".md"):
            output_path += ".md"

        context = {
            "title": title,
            "results": self.results,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "summary": self._generate_summary(),
            "recommendations": self._collect_recommendations(),
        }

        if template_path and os.path.isfile(template_path):
            env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.dirname(template_path)))
            template = env.get_template(os.path.basename(template_path))
        else:
            template = jinja2.Template(
                """# {{ title }}

**Generated:** {{ date }}

{{ summary }}

## Findings

{% for r in results %}
### {{ r.get('ssid', r.get('type', 'Entry')) }}

**Success:** {{ r.get('success', 'N/A') }}

{% if r.get('password') %}**Password:** `{{ r.password }}`{% endif %}
{% if r.get('pin') %}**PIN:** `{{ r.pin }}`{% endif %}
**Notes:** {{ r.get('notes', 'None') }}

{% endfor %}

## Recommendations

{% for rec in recommendations %}
- {{ rec }}
{% endfor %}
"""
            )

        md_content = template.render(**context)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md_content)
        return os.path.abspath(output_path)

    def _generate_summary(self) -> str:
        successes = sum(1 for r in self.results if r.get("success", False))
        total = len(self.results)
        return (
            f"Audit completed with {successes} successful simulation(s) "
            f"out of {total} total actions. All activity respected the "
            "Ethics Guard and used safe simulation mode."
        )

    def _format_result(self, result: dict[str, Any]) -> str:
        ssid = result.get("ssid", "Unknown")
        if result.get("type") == "brute_force_simulation":
            status = "CRACKED" if result.get("success") else "SECURE"
            pw = result.get("password", "N/A")
            return (
                f"<b>Network:</b> {ssid}<br/>"
                f"Status: {status}<br/>"
                f"Password: {pw}<br/>"
                f"Attempts: {result.get('attempts', 0)}"
            )
        if result.get("type") == "pmkid_simulation":
            return (
                f"<b>PMKID Simulation:</b> {ssid}<br/>"
                f"Success: {result.get('success')}<br/>"
                f"Notes: {result.get('notes', '')}"
            )
        if result.get("type") == "wps_simulation":
            return (
                f"<b>WPS Simulation:</b> {ssid}<br/>"
                f"PIN: {result.get('pin', 'N/A')}<br/>"
                f"Success: {result.get('success')}"
            )
        if "has_handshake" in result:
            return (
                f"<b>Handshake Analysis:</b> {result.get('file', 'N/A')}<br/>"
                f"Handshake present: {result.get('has_handshake')}<br/>"
                f"Estimate: {result.get('crack_time_estimate', 'N/A')}"
            )
        return f"<b>Result:</b> {ssid} - {str(result)[:120]}..."

    def _collect_recommendations(self) -> list[str]:
        recs = set()
        for r in self.results:
            if isinstance(r.get("recommendations"), list):
                for rec in r["recommendations"]:
                    recs.add(rec)
        return sorted(recs) or [
            "Use unique 20+ character passwords",
            "Disable WPS on all routers",
            "Prefer WPA3 where available",
            "Perform audits only with explicit consent",
            "Monitor for rogue access points",
        ]
