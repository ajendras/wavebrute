"""Report generation module for WaveBrute.

Uses ReportLab for PDF output and Jinja2 for HTML/Markdown with support for custom templates.
"""

from __future__ import annotations

import datetime
import os
from pathlib import Path
from typing import Any

import jinja2
from reportlab.lib.colors import HexColor, black
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle


class ReportBuilder:
    """Builds professional reports from audit results."""

    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = results or []

    @classmethod
    def from_results(cls, results: list[dict[str, Any]]) -> ReportBuilder:
        """Create builder from collected audit results."""
        return cls(results)

    def to_pdf(self, title: str = "WaveBrute Ethical WiFi Audit", output_path: str | None = None) -> str:
        """Generate PDF using ReportLab with neo-brutalist styling."""
        if output_path is None:
            output_path = "wavebrute_audit_report.pdf"
        output_path = str(Path(output_path).with_suffix(".pdf"))

        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=50,
            leftMargin=50,
            topMargin=50,
            bottomMargin=50,
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            name="Title",
            parent=styles["Title"],
            fontSize=22,
            textColor=HexColor("#ff004d"),
            spaceAfter=40,
            alignment=1,
        )
        heading_style = ParagraphStyle(
            name="Heading",
            parent=styles["Heading2"],
            fontSize=16,
            textColor=black,
            spaceAfter=20,
            borderColor=HexColor("#00ff9f"),
            borderWidth=2,
            borderPadding=(5, 5, 5, 5),
        )
        normal_style = styles["Normal"]

        story = [Paragraph(title, title_style)]
        story.append(Paragraph(f"<b>Date:</b> {datetime.datetime.now().strftime('%Y-%m-%d at %H:%M')}", normal_style))
        story.append(Spacer(1, 30))
        story.append(Paragraph("Key Findings", heading_style))

        for result in self.results:
            ssid = result.get("ssid", "Unknown Network")
            success = result.get("success", False)
            rtype = result.get("type", "audit")
            status = "✅ SUCCESS" if success else "❌ NO CRACK"
            story.append(Paragraph(f"<b>{ssid}</b> — {rtype.upper()} — {status}", normal_style))
            if result.get("password"):
                story.append(Paragraph(f"Password: {result['password']}", normal_style))
            if result.get("pin"):
                story.append(Paragraph(f"PIN: {result['pin']}", normal_style))
            if result.get("message"):
                story.append(Paragraph(result["message"], normal_style))
            story.append(Spacer(1, 15))

        story.append(Spacer(1, 30))
        story.append(Paragraph("Ethical Recommendations", heading_style))
        recs = [
            "1. Always obtain explicit written consent before any live audit.",
            "2. Disable WPS on all routers — it is fundamentally insecure.",
            "3. Use WPA3 with strong random 20+ character passwords.",
            "4. Monitor for unauthorized access points regularly.",
            "5. Never use default or predictable SSID names and passwords.",
        ]
        for rec in recs:
            story.append(Paragraph(rec, normal_style))
            story.append(Spacer(1, 6))

        doc.build(story)
        return output_path

    def to_html(
        self,
        title: str = "WaveBrute Audit",
        output_path: str | None = None,
        template_path: str | None = None,
    ) -> str:
        """Generate HTML report, optionally using custom Jinja2 template."""
        content = self.render_template(template_path=template_path, format="html", title=title)
        if output_path is None:
            output_path = "wavebrute_audit_report.html"
        output_path = str(Path(output_path).with_suffix(".html"))
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
        return output_path

    def to_markdown(
        self,
        title: str = "WaveBrute Audit",
        output_path: str | None = None,
        template_path: str | None = None,
    ) -> str:
        """Generate Markdown report."""
        content = self.render_template(template_path=template_path, format="md", title=title)
        if output_path is None:
            output_path = "wavebrute_audit_report.md"
        output_path = str(Path(output_path).with_suffix(".md"))
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
        return output_path

    def render_template(self, template_path: str | None = None, format: str = "html", title: str = "Audit Report") -> str:
        """Render report using custom or default template."""
        context = {
            "title": title,
            "results": self.results,
            "date": datetime.datetime.now().isoformat(),
            "summary": {
                "total": len(self.results),
                "success_count": sum(1 for r in self.results if r.get("success")),
                "recommendation": "This is a simulation. Always follow ethical guidelines and obtain consent for real audits."
            }
        }

        if template_path and os.path.exists(template_path):
            env = jinja2.Environment(loader=jinja2.FileSystemLoader("."))
            template = env.get_template(os.path.basename(template_path))
            return template.render(**context)

        if format.lower() in ("html", "htm"):
            return self._default_html_template(context)
        return self._default_md_template(context)

    def _default_html_template(self, context: dict[str, Any]) -> str:
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{context["title"]}</title>
    <style>
        body {{ font-family: 'Courier New', monospace; background: #111; color: #0f0; padding: 2rem; line-height: 1.6; }}
        h1 {{ color: #ff004d; border-bottom: 6px solid #00ff9f; padding-bottom: 10px; }}
        .result {{ background: #222; border: 4px solid #ff0; padding: 1rem; margin: 1rem 0; }}
    </style>
</head>
<body>
    <h1>{context["title"]}</h1>
    <p><strong>Generated:</strong> {context["date"]}</p>
    <h2>Summary</h2>
    <p>Total networks: {context["summary"]["total"]}<br>
       Successes: {context["summary"]["success_count"]}</p>
    <h2>Recommendations</h2>
    <p>{context["summary"]["recommendation"]}</p>
    <h2>Results</h2>
"""
        for r in context["results"]:
            html += f"""    <div class="result">
        <h3>{r.get("ssid", "Network")}</h3>
        <p>Success: {'Yes' if r.get("success") else 'No'}</p>
        <p>{r.get("message", "")}</p>
    </div>
"""
        html += "</body></html>"
        return html

    def _default_md_template(self, context: dict[str, Any]) -> str:
        md = f"""# {context["title"]}

**Generated:** {context["date"]}

## Summary

- Total networks audited: {context["summary"]["total"]}
- Successful cracks: {context["summary"]["success_count"]}

## Ethical Recommendations

{context["summary"]["recommendation"]}

## Detailed Results

"""
        for r in context["results"]:
            md += f"""
### {r.get("ssid", "Unknown")}

- **Type:** {r.get("type", "simulation")}
- **Outcome:** {'Cracked' if r.get("success") else 'Not cracked'}
- **Details:** {r.get("message", r.get("password", "N/A"))}

---
"""
        return md
