"""Report generation using ReportLab for PDF and Jinja2 for HTML/Markdown.

Supports custom Jinja2 templates for HTML/Markdown output while PDF remains
a clean, professional ReportLab document. Falls back gracefully on template
errors with a clear warning.
"""

from __future__ import annotations

import datetime
import os
import re
from pathlib import Path
from typing import Any

import jinja2
from jinja2.exceptions import TemplateError
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


class ReportBuilder:
    """Builds PDF, HTML and Markdown reports for audits."""

    def __init__(self) -> None:
        self.template_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader("."),
            autoescape=jinja2.select_autoescape(),
        )
        self.results: dict[str, Any] = {}

    def from_results(self, results: dict[str, Any]) -> ReportBuilder:
        """Load audit results for reporting."""
        self.results = results
        return self

    def to_pdf(
        self,
        output_path: str = "audit_report.pdf",
        title: str = "WaveBrute Ethical Audit Report",
    ) -> str:
        """Generate PDF report using ReportLab (no Table/TableStyle)."""
        doc = SimpleDocTemplate(output_path, pagesize=A4)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "TitleStyle",
            parent=styles["Title"],
            fontSize=24,
            textColor=HexColor("#ff004d"),
            spaceAfter=30,
        )
        heading_style = ParagraphStyle(
            "HeadingStyle",
            parent=styles["Heading2"],
            fontSize=16,
            textColor=HexColor("#00ff9f"),
            spaceAfter=12,
        )
        normal_style = styles["Normal"]
        footer_style = ParagraphStyle(
            "FooterStyle",
            parent=styles["Normal"],
            fontSize=10,
            textColor=HexColor("#ff004d"),
            spaceBefore=30,
        )

        story = []
        story.append(Paragraph(title, title_style))
        story.append(
            Paragraph(
                f"Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                normal_style,
            )
        )
        story.append(Spacer(1, 20))

        story.append(Paragraph("Audit Summary", heading_style))
        summary = f"Networks audited: {len(self.results)}. All operations ran in simulation mode."
        story.append(Paragraph(summary, normal_style))
        story.append(Spacer(1, 20))

        story.append(Paragraph("Detailed Findings", heading_style))
        for key, value in self.results.items():
            if isinstance(value, dict):
                success = value.get("success", False)
                status = "SUCCESS" if success else "NO CRACK"
                line = f"{key}: {status}"
                if value.get("password"):
                    line += f" – Password: {value['password']}"
                if value.get("pin"):
                    line += f" – PIN: {value['pin']}"
                if value.get("recommendation"):
                    line += f" – Recommendation: {value['recommendation']}"
                story.append(Paragraph(line, normal_style))
                story.append(Spacer(1, 8))

        story.append(Spacer(1, 30))
        story.append(
            Paragraph(
                "Remember: Only use WaveBrute on networks you own or have explicit "
                "written permission to test. Stay ethical.",
                footer_style,
            )
        )

        doc.build(story)
        return os.path.abspath(output_path)

    def render_template(
        self, template_path: str | None, context: dict[str, Any]
    ) -> str:
        """Render a custom Jinja2 template or fall back to default.

        Specific exceptions are caught and a warning is printed so the
        failure is never silent (satisfies S110/BLE001).
        """
        if template_path:
            try:
                template_name = Path(template_path).name
                template = self.template_env.get_template(template_name)
                return template.render(**context)
            except (TemplateError, OSError, ValueError) as exc:
                print(
                    f"Warning: Could not render custom template '{template_path}': "
                    f"{exc}. Falling back to default brutalist template."
                )

        # default brutalist template
        default = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{{ title }}</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Press+Start+2P&display=swap');
        body {
            background: #111111;
            color: #00ff9f;
            font-family: 'Press Start 2P', monospace;
            padding: 40px;
            line-height: 1.6;
            border: 12px solid #ff004d;
            margin: 20px;
        }
        h1 {
            color: #ffff00;
            border-bottom: 8px solid #ff004d;
            padding-bottom: 20px;
            text-transform: uppercase;
        }
        .brutalist-box {
            border: 6px solid #ffff00;
            background: #000000;
            padding: 25px;
            margin: 30px 0;
        }
        pre {
            background: #000000;
            padding: 20px;
            border: 4px solid #00ff9f;
            overflow: auto;
            color: #ff00aa;
        }
        footer {
            color: #ff004d;
            font-size: 0.8em;
            margin-top: 40px;
            border-top: 4px solid #ffff00;
            padding-top: 15px;
        }
    </style>
</head>
<body>
    <h1>{{ title }}</h1>
    <div class="brutalist-box">
        <p><strong>Date:</strong> {{ date }}</p>
        <p><strong>Summary:</strong> {{ summary }}</p>
    </div>
    <h2 style="color:#ffff00;">RESULTS</h2>
    <pre>{{ results | tojson(indent=2) }}</pre>
    <footer>
        ETHICAL AUDIT ONLY • USE RESPONSIBLY • WAVE BRUTE
    </footer>
</body>
</html>"""
        template = self.template_env.from_string(default)
        return template.render(**context)

    def to_html(
        self,
        output_path: str = "audit_report.html",
        template_path: str | None = None,
        title: str = "WaveBrute Audit Report",
    ) -> str:
        """Generate HTML (or Markdown) report.

        If the output_path ends with .md a basic Markdown version is produced.
        Custom Jinja2 templates are supported via the template_path argument.
        """
        context = {
            "title": title,
            "results": self.results,
            "date": datetime.datetime.now().isoformat(),
            "summary": f"Audited {len(self.results)} target(s) in simulation mode.",
        }

        content = self.render_template(template_path, context)

        if output_path.lower().endswith(".md"):
            # Very basic HTML-to-Markdown conversion for demo purposes
            md = re.sub(r"<h1>(.*?)</h1>", r"# \1", content, flags=re.IGNORECASE)
            md = re.sub(r"<h2.*?>(.*?)</h2>", r"## \1", md, flags=re.IGNORECASE)
            md = re.sub(r"<p>(.*?)</p>", r"\1\n\n", md, flags=re.IGNORECASE)
            md = re.sub(
                r"<pre>(.*?)</pre>",
                r"```\n\1\n```",
                md,
                flags=re.IGNORECASE | re.DOTALL,
            )
            md = re.sub(r"<[^>]+>", "", md)
            content = md.strip()

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)

        return os.path.abspath(output_path)
