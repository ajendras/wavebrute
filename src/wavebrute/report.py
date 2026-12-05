"""Report generation for WaveBrute.

Supports professional PDF reports via ReportLab (neo-brutalist styling with
thick borders and high-contrast colours) and HTML/Markdown via Jinja2.
Custom Jinja2 templates are fully supported for HTML and Markdown output
while PDF remains a clean, fixed professional layout.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

import jinja2
from reportlab.lib import colors
from reportlab.lib.colors import HexColor, black, white
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


class ReportBuilder:
    """Builds audit reports in PDF, HTML or Markdown.

    PDF uses ReportLab with thick-bordered neo-brutalist tables.
    HTML and Markdown support custom Jinja2 templates (context includes
    title, results, date, summary and recommendations). Falls back to
    built-in brutalist-styled templates.
    """

    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = results

    @classmethod
    def from_results(cls, results: list[dict[str, Any]]) -> ReportBuilder:
        return cls(results)

    def to_pdf(self, title: str, output_path: str) -> str:
        """Generate PDF report using ReportLab with neo-brutalist styling."""
        doc = SimpleDocTemplate(output_path, pagesize=A4)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            name="Title",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=28,
            textColor=HexColor("#ff004d"),
            alignment=1,
            spaceAfter=30,
            leading=30,
        )

        elements = []
        elements.append(Paragraph(title, title_style))
        elements.append(Spacer(1, 20))

        summary = (
            f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M')} | "
            f"{len(self.results)} findings (simulation mode)"
        )
        elements.append(Paragraph(summary, styles["Normal"]))
        elements.append(Spacer(1, 30))

        data = [["Type", "SSID", "Success", "Details"]]
        for r in self.results:
            typ = r.get("type", "unknown")[:20]
            ssid = r.get("ssid", "N/A")[:20]
            success = str(r.get("success", r.get("has_handshake", "N/A")))
            detail = (
                r.get("password")
                or r.get("pin")
                or r.get("notes", "")[:40]
                or "N/A"
            )
            data.append([typ, ssid, success, detail])

        table = Table(data, colWidths=[90, 110, 60, 190])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), HexColor("#ff004d")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), white),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 12),
                    ("BOTTOMPADDING", (0, 0), (-1, 0), 12),
                    ("BACKGROUND", (0, 1), (-1, -1), HexColor("#eeeeee")),
                    ("GRID", (0, 0), (-1, -1), 3, HexColor("#00ff9f")),
                    ("BOX", (0, 0), (-1, -1), 6, black),
                    ("FONTSIZE", (0, 1), (-1, -1), 10),
                ]
            )
        )
        elements.append(table)
        elements.append(Spacer(1, 30))

        rec_style = ParagraphStyle(
            name="Recommendations",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            spaceAfter=12,
        )
        elements.append(Paragraph("<b>Responsible Recommendations</b>", rec_style))
        elements.append(
            Paragraph(
                "• Always obtain explicit consent before live testing<br/>"
                "• Disable WPS on every router<br/>"
                "• Use WPA3 with unique 20+ character passwords<br/>"
                "• Monitor for rogue APs and review logs regularly<br/>"
                "• This report was generated entirely in simulation mode.",
                styles["Normal"],
            )
        )

        doc.build(elements)
        return os.path.abspath(output_path)

    def to_html(
        self, title: str, output_path: str, template_path: str | None = None
    ) -> str:
        """Render HTML report, using custom template if provided."""
        context = self._build_context(title)
        if template_path and os.path.isfile(template_path):
            with open(template_path, encoding="utf-8") as f:
                template = jinja2.Template(f.read())
        else:
            template = jinja2.Template(self._default_html_template())
        html = template.render(**context)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        return os.path.abspath(output_path)

    def to_markdown(
        self, title: str, output_path: str, template_path: str | None = None
    ) -> str:
        """Render Markdown report, using custom template if provided."""
        context = self._build_context(title)
        if template_path and os.path.isfile(template_path):
            with open(template_path, encoding="utf-8") as f:
                template = jinja2.Template(f.read())
        else:
            template = jinja2.Template(self._default_md_template())
        md = template.render(**context)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md)
        return os.path.abspath(output_path)

    def _build_context(self, title: str) -> dict[str, Any]:
        return {
            "title": title,
            "results": self.results,
            "date": datetime.now().isoformat(),
            "summary": (
                f"Audited {len(self.results)} items. All operations were "
                "safe in-memory simulations."
            ),
            "recommendations": [
                "Always obtain explicit written consent before any live audit",
                "Disable WPS on all routers immediately",
                "Use WPA3 with unique 20+ character passwords",
                "Regularly audit connected devices and router logs",
                "Only use tools like WaveBrute on networks you own or are authorized to test",
            ],
        }

    def _default_html_template(self) -> str:
        return """<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>{{ title }}</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Press+Start+2P&display=swap');
        body {
            font-family: 'Press Start 2P', monospace;
            background: #111111;
            color: #00ff9f;
            padding: 40px;
            line-height: 1.6;
        }
        .brutalist {
            background: #000000;
            border: 8px solid #ff004d;
            padding: 40px;
            box-shadow: 12px 12px 0 #ffff00;
            max-width: 960px;
            margin: 0 auto;
        }
        h1 {
            color: #ffff00;
            border-bottom: 6px solid #ff004d;
            padding-bottom: 20px;
            text-align: center;
            font-size: 2.2em;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 30px 0;
            border: 6px solid #00ff9f;
        }
        th, td {
            border: 4px solid #ffff00;
            padding: 14px;
            text-align: left;
        }
        th {
            background: #ff004d;
            color: white;
        }
        ul {
            margin-top: 30px;
        }
        li {
            margin-bottom: 12px;
            border-left: 6px solid #ffff00;
            padding-left: 14px;
        }
        .footer {
            margin-top: 60px;
            text-align: center;
            font-size: 0.8em;
            color: #555;
        }
    </style>
</head>
<body>
    <div class="brutalist">
        <h1>{{ title }}</h1>
        <p><strong>Date:</strong> {{ date }}</p>
        <p>{{ summary }}</p>

        <h2 style="color:#ffff00;">Findings</h2>
        <table>
            <tr>
                <th>Type</th>
                <th>SSID</th>
                <th>Success</th>
                <th>Detail</th>
            </tr>
            {% for r in results %}
            <tr>
                <td>{{ r.get('type', 'N/A') }}</td>
                <td>{{ r.get('ssid', 'N/A') }}</td>
                <td>{{ r.get('success', r.get('has_handshake', 'N/A')) }}</td>
                <td>{{ r.get('password') or r.get('pin') or r.get('notes', 'N/A') }}</td>
            </tr>
            {% endfor %}
        </table>

        <h2 style="color:#ffff00;">Recommendations</h2>
        <ul>
            {% for rec in recommendations %}
            <li>{{ rec }}</li>
            {% endfor %}
        </ul>

        <div class="footer">
            Generated by WaveBrute • Ethical by design • Simulation only
        </div>
    </div>
</body>
</html>"""

    def _default_md_template(self) -> str:
        return """# {{ title }}

**Date:** {{ date }}

{{ summary }}

## Findings

| Type | SSID | Success | Detail |
|------|------|---------|--------|
{% for r in results %}
| {{ r.get('type', 'N/A') }} | {{ r.get('ssid', 'N/A') }} | {{ r.get('success', r.get('has_handshake', 'N/A')) }} | {{ r.get('password') or r.get('pin') or r.get('notes', 'N/A') }} |
{% endfor %}

## Recommendations

{% for rec in recommendations %}
* {{ rec }}
{% endfor %}

---

**Generated by WaveBrute** — Ethical WiFi auditing toolkit (all actions were safe simulations).
"""

    def render_template(self, template_path: str, context: dict[str, Any]) -> str:
        """Low-level template rendering for custom Jinja2 files."""
        if not os.path.isfile(template_path):
            raise FileNotFoundError(f"Template not found: {template_path}")
        with open(template_path, encoding="utf-8") as f:
            template = jinja2.Template(f.read())
        return template.render(**context)
