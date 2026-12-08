"""Report generation using ReportLab for PDF and Jinja2 for HTML/Markdown."""

from __future__ import annotations

import datetime
import os
from pathlib import Path
from typing import Any

import jinja2
from reportlab.lib.colors import HexColor, black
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
            textColor=HexColor("#ff004d"),
            spaceAfter=30,
        )
        normal_style = styles["Normal"]
        story = []
        story.append(Paragraph(title, title_style))
        story.append(Spacer(1, 20))

        for ssid, res in self.results.items():
            if isinstance(res, dict):
                story.append(Paragraph(f"<b>Network:</b> {ssid}", normal_style))
                story.append(Spacer(1, 12))
                for k, v in res.items():
                    story.append(
                        Paragraph(
                            f"{k.replace('_', ' ').title()}: {v}", normal_style
                        )
                    )
                    story.append(Spacer(1, 6))
                story.append(Spacer(1, 20))

        doc.build(story)
        return output_path

    def render_template(
        self, template_path: str | None = None, **context: Any
    ) -> str:
        """Render a custom Jinja2 template or fall back gracefully."""
        if template_path is None or not os.path.exists(template_path):
            template_path = "examples/custom_report_template.jinja2"
        if not os.path.exists(template_path):
            return f"Report for {context.get('title', 'Audit')}"
        template = self.template_env.get_template(os.path.basename(template_path))
        return template.render(**context)

    def to_html(
        self,
        output_path: str | None = None,
        template_path: str | None = None,
        **kwargs: Any,
    ) -> str:
        """Render HTML/Markdown report via Jinja2."""
        context = {
            "title": kwargs.get("title", "WaveBrute Audit"),
            "results": self.results,
            "date": datetime.datetime.now().isoformat(),
            "summary": "Ethical audit completed in simulation mode. No real networks were harmed.",
            **kwargs,
        }
        content = self.render_template(template_path, **context)
        if output_path:
            Path(output_path).write_text(content, encoding="utf-8")
            return output_path
        return content

    def to_markdown(self, **kwargs: Any) -> str:
        """Markdown support via HTML template (can be post-processed)."""
        return self.to_html(**kwargs)
