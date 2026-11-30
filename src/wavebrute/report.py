"""Report generation for WaveBrute audits.

Supports PDF (via ReportLab with brutalist styling), Markdown, and HTML
(with inline neo-brutalist CSS). Used by Auditor.build_report().
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

import jinja2
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


class ReportBuilder:
    """Builds professional audit reports from collected results.

    Supports PDF (ReportLab), Markdown and HTML outputs. HTML uses
    neo-brutalist styling (thick borders, neon accents). All outputs
    include timelines, findings, AI hints and responsible-use notes.
    """

    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = results
        self.template_env = jinja2.Environment(
            loader=jinja2.BaseLoader(),
            autoescape=True,
        )

    @classmethod
    def from_results(cls, results: list[dict[str, Any]]) -> ReportBuilder:
        """Create builder from list of audit result dicts."""
        return cls(results)

    def render_template(self, title: str, fmt: str = "md") -> str:
        """Render results into a string template for Markdown/HTML."""
        context = {
            "title": title,
            "results": self.results,
            "generated_at": datetime.now().isoformat(),
            "total_findings": len([r for r in self.results if r.get("simulation", False)]),
        }
        if fmt == "md":
            template_str = """# {{ title }}

**Generated:** {{ generated_at }}
**Findings:** {{ total_findings }}

## Audit Results
{% for result in results %}
### {{ result.get('type', 'unknown').replace('_', ' ').title() }}
- SSID: {{ result.get('ssid', 'N/A') }}
- Success: {{ result.get('success', result.get('has_handshake', 'N/A')) }}
{% if result.get('password') or result.get('pin') %}
- Recovered: {{ result.get('password') or result.get('pin') }}
{% endif %}
- Timestamp: {{ result.get('timestamp', 'N/A') }}
{% endfor %}

**Recommendations**
- Use strong unique passwords (>20 chars)
- Disable WPS on all routers
- Prefer WPA3 where available
- Only audit networks you own or have explicit permission for
"""
        else:  # html
            template_str = """<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>{{ title }}</title>
    <style>
        body { font-family: monospace; background:#111; color:#0f0; margin:0; padding:40px; }
        h1 { background:#ff004d; color:#000; padding:30px; border:8px solid #00ff9f; text-align:center; font-size:42px; }
        .card { background:#1a1a1a; border:6px solid #ffff00; padding:20px; margin:20px 0; }
        table { border-collapse:collapse; width:100%; }
        th, td { border:4px solid #ff004d; padding:12px; text-align:left; }
        th { background:#ffff00; color:#000; }
    </style>
</head>
<body>
    <h1>{{ title }}</h1>
    <p>Generated: {{ generated_at }} • Simulations only</p>
    {% for result in results %}
    <div class="card">
        <h2>{{ result.get('type', 'unknown') }} — {{ result.get('ssid', 'N/A') }}</h2>
        <p>Success: <strong>{{ result.get('success', result.get('has_handshake', 'N/A')) }}</strong></p>
        {% if result.get('password') %}<p>Password: <strong>{{ result.get('password') }}</strong></p>{% endif %}
        {% if result.get('pin') %}<p>PIN: <strong>{{ result.get('pin') }}</strong></p>{% endif %}
    </div>
    {% endfor %}
    <footer style="margin-top:60px;border-top:6px solid #00ff9f;padding-top:20px;">
        Ethical audit only. Delete data after use.
    </footer>
</body>
</html>
"""
        template = self.template_env.from_string(template_str)
        return template.render(context)

    def to_pdf(
        self, title: str = "WaveBrute Ethical Audit Report", output_path: str | None = None
    ) -> str:
        """Generate PDF report using ReportLab with thick borders and brutalist colors."""
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"wavebrute_report_{timestamp}.pdf"
        if not str(output_path).lower().endswith(".pdf"):
            output_path = f"{output_path}.pdf"

        doc = SimpleDocTemplate(str(output_path), pagesize=A4, rightMargin=40, leftMargin=40)
        styles = getSampleStyleSheet()

        brutal_title = ParagraphStyle(
            "BrutalTitle",
            parent=styles["Title"],
            fontSize=28,
            textColor=colors.black,
            backColor=colors.yellow,
            borderColor=colors.black,
            borderWidth=6,
            borderPadding=(12, 12, 12, 12),
            spaceAfter=30,
        )
        normal = styles["Normal"]

        elements = [Paragraph(f"{title}", brutal_title), Spacer(1, 20)]

        data = [["Type", "Target", "Outcome", "Notes"]]
        for res in self.results:
            rtype = res.get("type", "unknown").replace("_", " ").upper()
            target = res.get("ssid", res.get("file", "N/A"))
            outcome = "SUCCESS" if res.get("success") or res.get("has_handshake") else "SIM"
            notes = (res.get("password") or res.get("pin") or res.get("notes", ""))[:35]
            data.append([rtype, target, outcome, notes])

        table = Table(data, colWidths=[110, 110, 70, 200])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.pink),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 14),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.lightgrey),
                    ("GRID", (0, 0), (-1, -1), 3, colors.black),
                    ("BOX", (0, 0), (-1, -1), 6, colors.black),
                ]
            )
        )
        elements.append(table)
        elements.append(Spacer(1, 30))
        elements.append(
            Paragraph(
                "All operations were performed in safe simulation mode. "
                "Use only on networks you own or have explicit written permission to test. "
                "WaveBrute encourages responsible security education.",
                normal,
            )
        )

        doc.build(elements)
        return os.path.abspath(str(output_path))

    def to_markdown(
        self, title: str = "WaveBrute Ethical Audit Report", output_path: str | None = None
    ) -> str:
        """Generate Markdown report (GitHub-friendly)."""
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"wavebrute_report_{timestamp}.md"
        if not str(output_path).lower().endswith((".md", ".markdown")):
            output_path = f"{output_path}.md"

        content = self.render_template(title, "md")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
        return os.path.abspath(str(output_path))

    def to_html(
        self, title: str = "WaveBrute Ethical Audit Report", output_path: str | None = None
    ) -> str:
        """Generate HTML report with embedded neo-brutalist styling."""
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"wavebrute_report_{timestamp}.html"
        if not str(output_path).lower().endswith(".html"):
            output_path = f"{output_path}.html"

        content = self.render_template(title, "html")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
        return os.path.abspath(str(output_path))
