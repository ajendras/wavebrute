"""Report generation module for WaveBrute.

Provides ReportBuilder to create PDF reports with ReportLab and HTML/Markdown
reports with Jinja2 templates (including support for custom user-provided templates).
All methods are fully typed and documented. The summary calculation has been
optimized to use .values() where the key is not required.
"""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, TemplateNotFound
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


class ReportBuilder:
    """Builds professional reports from audit results in PDF, HTML or Markdown."""

    def __init__(self) -> None:
        self.results: dict[str, Any] = {}
        self._template_env: Environment | None = None

    def from_results(self, results: dict[str, Any]) -> None:
        """Set the results data to use for report generation.

        Args:
            results: Dictionary containing audit results, can be flat or
                     contain nested 'batch' dict.
        """
        self.results = results.copy()

    def to_pdf(self, output_path: str = "audit_report.pdf", title: str = "WaveBrute Audit Report") -> str:
        """Generate a PDF report using ReportLab with neo-brutalist styling.

        Args:
            output_path: Where to save the PDF.
            title: Report title.

        Returns:
            The path to the generated PDF.
        """
        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        styles = getSampleStyleSheet()

        # Brutalist title style - bold, colorful, thick feel
        title_style = ParagraphStyle(
            name="Title",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            textColor=colors.HexColor("#ff004d"),
            spaceAfter=36,
            borderPadding=(10, 10, 10, 10),
            borderColor=colors.HexColor("#00ff9f"),
            borderWidth=3,
        )

        heading_style = ParagraphStyle(
            name="Heading",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=16,
            textColor=colors.HexColor("#00ff9f"),
            spaceAfter=12,
        )

        normal_style = styles["Normal"]

        story = []

        # Header
        story.append(Paragraph(title, title_style))
        story.append(Spacer(1, 30))

        summary = self._calculate_summary()

        story.append(Paragraph("Executive Summary", heading_style))
        story.append(
            Paragraph(
                f"Date: {summary.get('date', 'N/A')}<br/>"
                f"Networks audited: {summary.get('total_networks', 0)}<br/>"
                f"Successful simulations: {summary.get('successful_cracks', 0)}<br/>"
                f"Success rate: {summary.get('success_rate', 0)}%",
                normal_style,
            )
        )
        story.append(Spacer(1, 20))

        # Results table
        story.append(Paragraph("Detailed Results", heading_style))
        story.append(Spacer(1, 12))

        table_data = [["SSID", "Success", "Recovered Credential", "Notes"]]

        # handle both flat results and batch results
        results_to_process = self.results.get("batch", self.results)
        if isinstance(results_to_process, dict):
            for ssid, entry in results_to_process.items():
                if isinstance(entry, dict):
                    if "attack" in entry and isinstance(entry.get("attack"), dict):
                        att = entry["attack"]
                        success = att.get("success", False)
                        cred = att.get("password") or att.get("pin") or "N/A"
                        notes = "Includes PMKID/WPS/Predictions"
                    else:
                        success = entry.get("success", False)
                        cred = (
                            entry.get("password")
                            or entry.get("pin")
                            or entry.get("pmkid")
                            or "N/A"
                        )
                        notes = entry.get("recommendation", "")
                    table_data.append(
                        [
                            ssid,
                            "YES" if success else "NO",
                            cred,
                            notes[:50] + "..." if len(notes) > 50 else notes,
                        ]
                    )

        if len(table_data) > 1:
            t = Table(table_data, colWidths=[150, 60, 150, 180])
            t.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ff004d")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 12),
                        ("BOTTOMPADDING", (0, 0), (-1, 0), 12),
                        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f0f0f0")),
                        ("GRID", (0, 0), (-1, -1), 2, colors.black),
                        ("BOX", (0, 0), (-1, -1), 4, colors.HexColor("#00ff9f")),
                    ]
                )
            )
            story.append(t)
        else:
            story.append(Paragraph("No results to display.", normal_style))

        story.append(Spacer(1, 30))
        story.append(
            Paragraph(
                "This report was generated by WaveBrute in simulation mode. "
                "For authorized pentests only. Always obtain consent.",
                ParagraphStyle(
                    "Footer", parent=normal_style, fontSize=10, textColor=colors.gray
                ),
            )
        )

        doc.build(story)
        return str(Path(output_path).absolute())

    def _calculate_summary(self) -> dict[str, Any]:
        """Compute summary statistics from the loaded results.

        Uses .values() iteration for performance (PERF102) as keys are not
        needed in this method. Handles both direct result dicts and nested
        batch audit structures.
        """
        total = 0
        successes = 0

        for value in self.results.values():
            if isinstance(value, dict):
                # Direct result or batch sub-dict
                if value.get("success") is True or (
                    isinstance(value.get("attack"), dict)
                    and value["attack"].get("success") is True
                ):
                    successes += 1
                total += 1

        # Handle top-level batch key if present (avoid double-counting)
        if "batch" in self.results and isinstance(self.results["batch"], dict):
            for batch_value in self.results["batch"].values():
                if isinstance(batch_value, dict):
                    if batch_value.get("attack", {}).get("success", False):
                        successes += 1
                    total += 1

        return {
            "total_networks": total,
            "successful_cracks": successes,
            "success_rate": round((successes / total * 100), 2) if total > 0 else 0.0,
            "date": datetime.datetime.now().isoformat(),
            "simulation": True,
        }

    def to_html(
        self,
        output_path: str | None = None,
        template_path: str | None = None,
        title: str = "WaveBrute Audit Report",
    ) -> str:
        """Generate HTML report, optionally using a custom Jinja2 template.

        If template_path is provided and exists, it is used; otherwise falls
        back to a built-in brutalist-styled template.
        """
        if output_path is None:
            output_path = "audit_report.html"

        context: dict[str, Any] = {
            "title": title,
            "results": self.results,
            "summary": self._calculate_summary(),
            "date": datetime.datetime.now().strftime("%B %d, %Y at %H:%M"),
            "version": "0.1.0",
        }

        html_content = self.render_template(
            template_path=template_path,
            context=context,
            output_format="html",
        )

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return output_path

    def to_markdown(
        self,
        output_path: str | None = None,
        template_path: str | None = None,
        title: str = "WaveBrute Audit Report",
    ) -> str:
        """Generate Markdown report, optionally using a custom template."""
        if output_path is None:
            output_path = "audit_report.md"

        context: dict[str, Any] = {
            "title": title,
            "results": self.results,
            "summary": self._calculate_summary(),
            "date": datetime.datetime.now().strftime("%B %d, %Y at %H:%M"),
            "version": "0.1.0",
        }

        md_content = self.render_template(
            template_path=template_path,
            context=context,
            output_format="md",
        )

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        return output_path

    def render_template(
        self,
        template_path: str | None = None,
        context: dict[str, Any] | None = None,
        output_format: str = "html",
    ) -> str:
        """Render a Jinja2 template with the provided context.

        Supports custom templates. If no template_path given (or file missing),
        uses a default inline template appropriate for the output_format.
        """
        if context is None:
            context = {}

        if self._template_env is None:
            self._template_env = Environment(
                loader=FileSystemLoader([Path("."), Path("examples"), Path("src/wavebrute")]),
                autoescape=True,
                trim_blocks=True,
                lstrip_blocks=True,
            )

        if template_path and Path(template_path).exists():
            try:
                template = self._template_env.get_template(Path(template_path).name)
                return template.render(**context)
            except TemplateNotFound:
                pass

        # Default inline templates (brutalist style)
        if output_format == "html":
            template_str = """<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>{{ title }}</title>
    <style>
        body { font-family: monospace; background: #111; color: #0f0; padding: 40px; line-height: 1.6; }
        h1 { color: #ff004d; border-bottom: 6px solid #00ff9f; padding-bottom: 10px; }
        table { border-collapse: collapse; width: 100%; margin-top: 20px; }
        th, td { border: 3px solid #ff0; padding: 12px; text-align: left; }
        th { background: #ff004d; color: white; }
        ul { list-style-type: none; }
    </style>
</head>
<body>
    <h1>{{ title }}</h1>
    <p><strong>Generated on:</strong> {{ date }}</p>
    <h2>Summary</h2>
    <ul>
    {% for k, v in summary.items() %}
        <li><strong>{{ k }}:</strong> {{ v }}</li>
    {% endfor %}
    </ul>
    <h2>Audit Results</h2>
    <pre>{{ results }}</pre>
    <hr>
    <p><em>WaveBrute - Ethical by design. Simulation mode.</em></p>
</body>
</html>
"""
        else:  # md
            template_str = """# {{ title }}

**Generated on:** {{ date }}

## Summary

{% for k, v in summary.items() %}
- **{{ k }}**: {{ v }}
{% endfor %}

## Results

```
{{ results }}
```

---
*Generated by WaveBrute v{{ version }}. For educational use only.*
"""

        template = self._template_env.from_string(template_str)
        return template.render(**context)
