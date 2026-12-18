"""Report generation for WaveBrute audits.

Provides the ReportBuilder class that aggregates simulation and analysis
results into professional PDF reports (via ReportLab) or customizable
HTML/Markdown outputs (via Jinja2 templates).

Supports custom templates via the template_path parameter. The default
templates include brutalist styling consistent with the GUI.

All public methods are fully typed and documented.
"""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, TemplateNotFound
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle


class ReportBuilder:
    """Builder for multi-format audit reports.

    Collects results from Auditor (attack simulations, PMKID, WPS,
    predictions, handshake analysis) and renders them into PDF (ReportLab)
    or HTML/Markdown (Jinja2 with optional custom template).

    The PDF is always a clean professional layout. HTML/Markdown can be
    fully customized while preserving the neo-brutalist aesthetic via CSS.
    """

    def __init__(self) -> None:
        """Initialize a new ReportBuilder with empty results container."""
        self.results: dict[str, Any] = {}
        self.date: str = datetime.datetime.now().isoformat()

    def from_results(self, results: dict[str, Any]) -> None:
        """Load audit results from an Auditor instance.

        This is the primary entry point for populating the builder before
        calling any render method (to_pdf, to_html, to_markdown).

        Args:
            results: Dictionary containing simulation results, typically
                from auditor.results (keys like ssid, 'handshake', 'batch',
                or nested structures for batch_audit).
        """
        self.results = results or {}
        self.date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def to_pdf(
        self, output_path: str, title: str = "WaveBrute Audit Report"
    ) -> str:
        """Generate a professional PDF report using ReportLab.

        Creates a structured document with title, summary, per-network
        findings (attack success, passwords found, recommendations),
        timelines and responsible disclosure notes. The layout uses
        neo-brutalist inspired colors (hot pink accents, lime headings)
        while remaining clean and print-friendly.

        Args:
            output_path: Path where the PDF will be saved.
            title: Report title displayed on the first page.

        Returns:
            Absolute path to the generated PDF file.
        """
        output_dir = Path(output_path).parent
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)

        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        styles = getSampleStyleSheet()

        # Brutalist-inspired custom styles
        title_style = ParagraphStyle(
            "TitleStyle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            textColor=colors.HexColor("#ff004d"),
            spaceAfter=30,
            alignment=1,
        )

        heading_style = ParagraphStyle(
            "HeadingStyle",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=16,
            textColor=colors.HexColor("#00ff9f"),
            spaceAfter=12,
            borderColor=colors.black,
            borderWidth=2,
            borderPadding=(4, 8),
        )

        story = []

        # Header
        story.append(Paragraph(title, title_style))
        story.append(
            Paragraph(
                f"Generated on: {self.date} — Simulation Mode",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 30))

        # Summary
        story.append(Paragraph("Executive Summary", heading_style))
        summary = self._generate_summary()
        story.append(Paragraph(summary, styles["Normal"]))
        story.append(Spacer(1, 20))

        # Findings table
        story.append(Paragraph("Audit Findings", heading_style))
        data = self._prepare_table_data()
        if len(data) > 1:  # header + at least one row
            table = Table(data, colWidths=[120, 140, 200])
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ff004d")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 12),
                        ("BOTTOMPADDING", (0, 0), (-1, 0), 12),
                        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8f8f8")),
                        ("GRID", (0, 0), (-1, -1), 2, colors.black),
                        ("BOX", (0, 0), (-1, -1), 4, colors.black),
                    ]
                )
            )
            story.append(table)
        else:
            story.append(Paragraph("No findings to display.", styles["Normal"]))

        story.append(Spacer(1, 30))

        # Recommendations
        story.append(Paragraph("Responsible Recommendations", heading_style))
        story.append(
            Paragraph(
                "• Use strong, unique passwords (minimum 20 characters)<br/>"
                "• Disable WPS on all routers<br/>"
                "• Prefer WPA3 where possible<br/>"
                "• Regularly rotate credentials and monitor for rogue APs<br/>"
                "• Perform audits only with explicit written authorization",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 20))

        story.append(
            Paragraph(
                "This report was generated by WaveBrute in safe simulation "
                "mode. Live network operations require explicit consent and "
                "legal authorization.",
                styles["Italic"],
            )
        )

        doc.build(story)
        return str(Path(output_path).absolute())

    def to_html(
        self,
        output_path: str | None = None,
        template_path: str | None = None,
        title: str = "WaveBrute Audit Report",
    ) -> str:
        """Render results as HTML using a Jinja2 template.

        If template_path is supplied and exists it is used; otherwise a
        built-in neo-brutalist HTML template is rendered. The output
        includes thick borders, high-contrast colors and a summary of
        all simulation results.

        Args:
            output_path: Where to save the HTML file.
                Defaults to "audit_report.html".
            template_path: Optional path to a custom .jinja2 template.
            title: Report title passed into the template context.

        Returns:
            Absolute path to the generated HTML file.
        """
        if output_path is None:
            output_path = "audit_report.html"

        content = self.render_template(
            template_path=template_path, title=title, format="html"
        )

        output_dir = Path(output_path).parent
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)

        return str(Path(output_path).absolute())

    def to_markdown(
        self,
        output_path: str | None = None,
        template_path: str | None = None,
        title: str = "WaveBrute Audit Report",
    ) -> str:
        """Render results as Markdown using a Jinja2 template.

        If template_path is supplied and exists it is used; otherwise a
        built-in Markdown template is rendered.

        Args:
            output_path: Where to save the Markdown file.
                Defaults to "audit_report.md".
            template_path: Optional path to a custom .jinja2 template.
            title: Report title passed into the template context.

        Returns:
            Absolute path to the generated Markdown file.
        """
        if output_path is None:
            output_path = "audit_report.md"

        content = self.render_template(
            template_path=template_path, title=title, format="md"
        )

        output_dir = Path(output_path).parent
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)

        return str(Path(output_path).absolute())

    def render_template(
        self,
        template_path: str | None = None,
        title: str = "WaveBrute Audit Report",
        format: str = "html",
    ) -> str:
        """Render a Jinja2 template with the current results as context.

        The context dictionary always contains:
            - title (str)
            - results (dict)
            - date (str)
            - summary (str)
            - format ("html" or "md")

        If a custom template_path is provided but cannot be loaded, the
        built-in default template for the requested format is used.

        Args:
            template_path: Path to a custom Jinja2 (.jinja2 or .j2) file.
            title: Title for the rendered report.
            format: Output format hint ("html" or "md") used to select
                the appropriate default template.

        Returns:
            Rendered template content as a string.

        Raises:
            TemplateNotFound: Only if a custom template was requested and
                is missing (the default templates never raise).
        """
        context: dict[str, Any] = {
            "title": title,
            "results": self.results,
            "date": self.date,
            "summary": self._generate_summary(),
            "format": format,
        }

        if template_path:
            template_path_obj = Path(template_path)
            if template_path_obj.exists():
                env = Environment(
                    loader=FileSystemLoader(str(template_path_obj.parent)),
                    autoescape=True,
                )
                try:
                    template = env.get_template(template_path_obj.name)
                    return template.render(**context)
                except TemplateNotFound:
                    pass  # fall through to built-in

        # Built-in defaults
        if format == "html":
            return self._default_html_template(context)
        return self._default_md_template(context)

    def _generate_summary(self) -> str:
        """Generate a human-readable text summary from loaded results.

        Counts successful simulations (including nested batch results)
        and produces a one-sentence overview. Used by PDF, HTML and
        Markdown renderers.

        Returns:
            Summary paragraph.
        """
        if not self.results:
            return "No audit results available."

        successes = 0
        total = 0

        for key, value in self.results.items():
            if isinstance(value, dict):
                # Direct result or batch sub-dict
                if value.get("success") or (
                    isinstance(value.get("attack"), dict)
                    and value["attack"].get("success")
                ):
                    successes += 1
                total += 1
            elif isinstance(value, list):
                # e.g. predictions list
                total += 1

        return (
            f"Audit completed on {self.date}. "
            f"{successes} of {total} simulation component(s) succeeded. "
            "All operations performed safely in simulation mode."
        )

    def _prepare_table_data(self) -> list[list[str]]:
        """Prepare tabular data for the PDF findings table.

        Returns:
            List of rows. First row is a header.
        """
        data: list[list[str]] = [["Network / Component", "Outcome", "Recommendation"]]

        for identifier, result in self.results.items():
            if isinstance(result, dict):
                success = result.get("success", False)
                outcome = "CRACKED" if success else "SECURE"
                rec = result.get(
                    "recommendation",
                    "Use a strong unique passphrase and WPA3 encryption.",
                )
                data.append([str(identifier), outcome, rec])
            elif isinstance(result, list):
                # predictions list
                data.append([str(identifier), "PREDICTIONS", f"{len(result)} generated"])

        return data

    def _default_html_template(self, context: dict[str, Any]) -> str:
        """Return a self-contained neo-brutalist HTML template.

        Uses thick borders, high-contrast neon colors and monospace
        typography consistent with the WaveBrute GUI.
        """
        results_json = str(context["results"]).replace(
            "&", "&amp;"
        ).replace("<", "&lt;").replace(">", "&gt;")
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{context["title"]}</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Press+Start+2P&display=swap');
        body {{
            font-family: 'Press Start 2P', monospace;
            background: #111111;
            color: #00ff9f;
            padding: 40px;
            line-height: 1.6;
            max-width: 960px;
            margin: 0 auto;
        }}
        h1 {{
            border: 8px solid #ff004d;
            padding: 20px;
            text-align: center;
            color: #ff004d;
            background: #222;
            margin-bottom: 40px;
        }}
        .summary {{
            border: 6px solid #ffff00;
            padding: 24px;
            background: #1a1a1a;
            margin-bottom: 40px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 30px 0;
        }}
        th, td {{
            border: 4px solid #00ff9f;
            padding: 12px 16px;
            text-align: left;
        }}
        th {{
            background: #ff004d;
            color: white;
        }}
        pre {{
            background: #000;
            padding: 20px;
            border: 6px solid #ffff00;
            overflow: auto;
            font-size: 0.9em;
        }}
        footer {{
            margin-top: 80px;
            padding-top: 20px;
            border-top: 6px solid #ff004d;
            text-align: center;
            color: #666;
            font-size: 0.8em;
        }}
    </style>
</head>
<body>
    <h1>{context["title"]}</h1>
    <div class="summary">
        <h2>SUMMARY</h2>
        <p>{context["summary"]}</p>
    </div>

    <h2>FINDINGS</h2>
    <pre>{results_json}</pre>

    <footer>
        Generated by WaveBrute • Ethical simulation only •
        {context["date"]}
    </footer>
</body>
</html>
"""

    def _default_md_template(self, context: dict[str, Any]) -> str:
        """Return a simple Markdown template for text-based reports."""
        return f"""# {context["title"]}

**Date:** {context["date"]}

## Summary

{context["summary"]}

## Detailed Results

```json
{context["results"]}
```

---

*Report generated by WaveBrute. All actions were performed in safe simulation mode.
For authorized penetration tests and educational demonstrations only.*
"""
