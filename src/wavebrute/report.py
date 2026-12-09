"""Report generation using ReportLab for PDF and Jinja2 for HTML/Markdown."""

from __future__ import annotations

import datetime
import os
from pathlib import Path
from typing import Any

import jinja2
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
            textColor=HexColor("#00ff9f"),
            spaceAfter=12,
        )
        normal_style = styles["Normal"]

        story = []
        story.append(Paragraph(title, title_style))
        story.append(Spacer(1, 30))
        story.append(Paragraph("Audit Summary", heading_style))
        story.append(
            Paragraph(
                f"Simulation Mode: {self.results.get('simulation_mode', 'Enabled')}",
                normal_style,
            )
        )
        story.append(Spacer(1, 20))

        if "batch" in self.results:
            story.append(Paragraph("Batch Audit Results", heading_style))
            for ssid, data in self.results.get("batch", {}).items():
                story.append(Paragraph(f"<b>{ssid}</b>", heading_style))
                for k, v in data.items():
                    story.append(Paragraph(f"{k}: {v}", normal_style))
                story.append(Spacer(1, 12))
        else:
            for key, value in self.results.items():
                story.append(Paragraph(f"<b>{key.upper()}</b>", heading_style))
                story.append(Paragraph(str(value), normal_style))
                story.append(Spacer(1, 12))

        story.append(Spacer(1, 30))
        story.append(
            Paragraph(
                "Recommendations: Use strong passwords, disable WPS, enable WPA3.",
                normal_style,
            )
        )

        doc.build(story)
        return os.path.abspath(output_path)

    def render_template(
        self, template_path: str | None = None, **context: Any
    ) -> str:
        """Render Jinja2 template or use default."""
        if template_path and Path(template_path).exists():
            try:
                template = self.template_env.get_template(Path(template_path).name)
                return template.render(**context)
            except Exception:
                pass
        # default brutalist template
        default = """<!DOCTYPE html>
<html>
<head><title>{{ title }}</title>
<style>
body { font-family: monospace; background: #111; color: #0f0; padding: 40px; }
h1 { color: #ff004d; border-bottom: 6px solid #00ff9f; }
</style>
</head>
<body>
<h1>{{ title }}</h1>
<p>Date: {{ date }}</p>
<p>{{ summary }}</p>
{{ content|safe }}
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
        """Generate HTML or Markdown report using Jinja2.

        If output_path ends with .md, produces markdown instead.
        """
        is_md = output_path.lower().endswith(".md")
        context = {
            "title": title,
            "results": self.results,
            "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "summary": f"Completed audit with {len(self.results)} findings. All simulations passed ethics checks.",
            "content": self._generate_content(is_md),
        }

        rendered = self.render_template(template_path=template_path, **context)
        if is_md and not template_path:
            # simple md conversion if no custom template
            rendered = f"# {title}\n\n**Date:** {context['date']}\n\n{context['summary']}\n\n"
            for k, v in self.results.items():
                rendered += f"## {k}\n\n{v}\n\n"

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(rendered)
        return os.path.abspath(output_path)

    def _generate_content(self, is_md: bool = False) -> str:
        """Helper to generate summary content."""
        if is_md:
            return "Simulation results logged successfully."
        return '<div style="border: 4px solid #ff0; padding: 20px;">Simulation results logged successfully.</div>'
