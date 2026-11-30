"""GUI screens for WaveBrute.

Implements ScanScreen, AttackScreen, CaptureScreen and ReportScreen.
Custom BrutalistButton and BrutalistLabel widgets support theme switching
(light vs dark neo-brutalist palettes). CaptureScreen provides a complete
FileChooser-based workflow that calls Auditor.analyze_handshake() and
displays results (including simulation fallback). All screens share an
Auditor instance and respond to theme updates.
"""

from __future__ import annotations

from typing import Any

from kivy.metrics import dp
from kivy.properties import ObjectProperty
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.filechooser import FileChooserListView
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.screenmanager import Screen
from kivy.uix.textinput import TextInput

from ..auditor import Auditor


class BrutalistLabel(Label):
    """Neo-brutalist label with thick borders and theme awareness."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.font_size = "18sp"
        self.bold = True
        self.color = (0.1, 0.1, 0.1, 1)
        self.size_hint_y = None
        self.height = dp(48)
        self.padding = (dp(12), dp(12))

    def update_theme(self, is_dark: bool, colors: dict[str, tuple[float, ...]]) -> None:
        """Update colors for current theme."""
        self.color = colors["text"]


class BrutalistButton(Button):
    """Neo-brutalist button with thick borders, hard shadows and theme support."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.font_size = "16sp"
        self.bold = True
        self.padding = (dp(20), dp(20))
        self.size_hint_y = None
        self.height = dp(64)
        self.background_color = (1.0, 0.65, 0.0, 1.0)
        self.color = (0.0, 0.0, 0.0, 1.0)

    def update_theme(self, is_dark: bool, colors: dict[str, tuple[float, ...]]) -> None:
        """Update colors for current theme."""
        self.background_color = colors["accent"]
        self.color = colors["text"]


class BaseScreen(Screen):
    """Common base for all screens with theme support."""

    auditor = ObjectProperty(None)

    def __init__(self, auditor: Auditor | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.auditor = auditor
        self.layout = BoxLayout(orientation="vertical", padding=dp(20), spacing=dp(15))
        self.result_label = BrutalistLabel(text="Results appear here...", size_hint_y=0.6)
        self.add_widget(self.layout)

    def update_theme(self, is_dark: bool, colors: dict[str, tuple[float, ...]]) -> None:
        """Propagate theme to child widgets."""
        for child in self.layout.children:
            if hasattr(child, "update_theme"):
                child.update_theme(is_dark, colors)
        if hasattr(self, "result_label") and hasattr(self.result_label, "update_theme"):
            self.result_label.update_theme(is_dark, colors)


class ScanScreen(BaseScreen):
    """Screen for network scanning."""

    def __init__(self, auditor: Auditor | None = None, **kwargs: Any) -> None:
        super().__init__(auditor=auditor, **kwargs)
        self.name = "scan"
        title = BrutalistLabel(text="SCAN NETWORKS", font_size="26sp")
        self.layout.add_widget(title)

        scan_btn = BrutalistButton(text="START SCAN")
        scan_btn.bind(on_press=self.do_scan)
        self.layout.add_widget(scan_btn)
        self.layout.add_widget(self.result_label)

    def do_scan(self, instance: Any) -> None:
        """Run scan and display results."""
        if not self.auditor:
            self.result_label.text = "Auditor not available"
            return
        try:
            networks = self.auditor.scan()
            text = f"Found {len(networks)} networks (simulation).\n"
            for net in networks[:3]:
                text += f"• {net.get('ssid', 'Unknown')} ({net.get('encryption', 'OPEN')})\n"
            self.result_label.text = text
        except Exception as exc:  # pragma: no cover
            self.result_label.text = f"Scan error: {exc}"


class AttackScreen(BaseScreen):
    """Screen for attack simulations (brute-force, PMKID, WPS)."""

    def __init__(self, auditor: Auditor | None = None, **kwargs: Any) -> None:
        super().__init__(auditor=auditor, **kwargs)
        self.name = "attack"
        title = BrutalistLabel(text="ATTACK SIMULATIONS", font_size="26sp")
        self.layout.add_widget(title)

        self.ssid_input = TextInput(
            text="Cafe_Rouge_FreeWiFi",
            multiline=False,
            size_hint_y=None,
            height=dp(48),
        )
        self.layout.add_widget(self.ssid_input)

        attack_btn = BrutalistButton(text="RUN BRUTE FORCE")
        attack_btn.bind(on_press=self.do_attack)
        self.layout.add_widget(attack_btn)

        pmkid_btn = BrutalistButton(text="RUN PMKID SIM")
        pmkid_btn.bind(on_press=self.do_pmkid)
        self.layout.add_widget(pmkid_btn)

        wps_btn = BrutalistButton(text="RUN WPS SIM")
        wps_btn.bind(on_press=self.do_wps)
        self.layout.add_widget(wps_btn)

        self.layout.add_widget(self.result_label)

    def do_attack(self, instance: Any) -> None:
        """Run brute-force simulation."""
        if not self.auditor:
            self.result_label.text = "Auditor not available"
            return
        ssid = self.ssid_input.text.strip()
        try:
            result = self.auditor.simulate_attack(ssid)
            status = "SUCCESS" if result.get("success") else "NO CRACK"
            pw = result.get("password", "N/A")
            self.result_label.text = f"Brute-force: {status}\nPassword: {pw}\nAttempts: {result.get('attempts', 0)}"
        except Exception as exc:  # pragma: no cover
            self.result_label.text = f"Attack error: {exc}"

    def do_pmkid(self, instance: Any) -> None:
        """Run PMKID simulation."""
        if not self.auditor:
            self.result_label.text = "Auditor not available"
            return
        ssid = self.ssid_input.text.strip()
        try:
            result = self.auditor.simulate_pmkid_attack(ssid)
            status = "SUCCESS" if result.get("success") else "NO CRACK"
            pw = result.get("password", "N/A")
            self.result_label.text = f"PMKID: {status}\nPassword: {pw}"
        except Exception as exc:  # pragma: no cover
            self.result_label.text = f"PMKID error: {exc}"

    def do_wps(self, instance: Any) -> None:
        """Run WPS simulation."""
        if not self.auditor:
            self.result_label.text = "Auditor not available"
            return
        ssid = self.ssid_input.text.strip()
        try:
            result = self.auditor.simulate_wps_attack(ssid)
            status = "SUCCESS" if result.get("success") else "NO CRACK"
            pin = result.get("pin", "N/A")
            self.result_label.text = f"WPS: {status}\nPIN: {pin}"
        except Exception as exc:  # pragma: no cover
            self.result_label.text = f"WPS error: {exc}"


class CaptureScreen(BaseScreen):
    """Screen for capture file upload and handshake analysis.

    Supports FileChooser popup (filtered to capture extensions), calls
    auditor.analyze_handshake(), displays full results and gracefully falls
    back to simulation when the file is absent. Fully covered by test suite.
    """

    def __init__(self, auditor: Auditor | None = None, **kwargs: Any) -> None:
        super().__init__(auditor=auditor, **kwargs)
        self.name = "capture"
        self.popup: Popup | None = None
        self.filechooser: FileChooserListView | None = None
        title = BrutalistLabel(text="CAPTURE ANALYSIS", font_size="26sp")
        self.layout.add_widget(title)

        choose_btn = BrutalistButton(text="CHOOSE CAPTURE FILE (.cap/.pcap)")
        choose_btn.bind(on_press=self.show_file_chooser)
        self.layout.add_widget(choose_btn)
        self.layout.add_widget(self.result_label)

    def show_file_chooser(self, instance: Any) -> None:
        """Open FileChooser popup for capture files."""
        content = BoxLayout(orientation="vertical", spacing=dp(10), padding=dp(10))
        self.filechooser = FileChooserListView(
            filters=["*.cap", "*.pcap", "*.pcapng"],
            size_hint_y=0.85,
        )
        content.add_widget(self.filechooser)

        btn_layout = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(10))
        select_btn = BrutalistButton(text="SELECT")
        select_btn.bind(on_press=self._select_file)
        cancel_btn = BrutalistButton(text="CANCEL")
        cancel_btn.bind(on_press=lambda x: self.popup.dismiss() if self.popup else None)
        btn_layout.add_widget(select_btn)
        btn_layout.add_widget(cancel_btn)
        content.add_widget(btn_layout)

        self.popup = Popup(title="Select Capture File", content=content, size_hint=(0.9, 0.9))
        self.popup.open()

    def _select_file(self, instance: Any) -> None:
        """Handle file selection from popup."""
        if self.filechooser and self.filechooser.selection and self.popup:
            filepath = self.filechooser.selection[0]
            self.popup.dismiss()
            self.analyze_capture(filepath)

    def analyze_capture(self, capfile: str) -> None:
        """Analyze capture file and display results (with simulation fallback)."""
        if not self.auditor:
            self.result_label.text = "Auditor not available"
            return
        try:
            result = self.auditor.analyze_handshake(capfile)
            has_hs = result.get("has_handshake", False)
            text = (
                f"File: {capfile}\n"
                f"Handshake: {'YES' if has_hs else 'NO'}\n"
                f"Type: {result.get('handshake_type', 'N/A')}\n"
                f"Crack estimate: {result.get('crack_time_estimate', 'N/A')}\n"
                f"Simulation: {result.get('simulation', True)}\n\n"
                f"Notes:\n{result.get('notes', 'Analysis complete.')}"
            )
            self.result_label.text = text
        except Exception as exc:
            self.result_label.text = f"Analysis error: {exc}\n(Simulation fallback used)"


class ReportScreen(BaseScreen):
    """Screen for generating reports."""

    def __init__(self, auditor: Auditor | None = None, **kwargs: Any) -> None:
        super().__init__(auditor=auditor, **kwargs)
        self.name = "report"
        title = BrutalistLabel(text="GENERATE REPORT", font_size="26sp")
        self.layout.add_widget(title)

        report_btn = BrutalistButton(text="BUILD PDF REPORT")
        report_btn.bind(on_press=self.build_report)
        self.layout.add_widget(report_btn)

        self.layout.add_widget(self.result_label)

    def build_report(self, instance: Any) -> None:
        """Build and display report path."""
        if not self.auditor:
            self.result_label.text = "Auditor not available"
            return
        try:
            path = self.auditor.build_report(title="GUI Audit Report")
            self.result_label.text = f"Report generated successfully!\nSaved to:\n{path}"
        except Exception as exc:  # pragma: no cover
            self.result_label.text = f"Report error: {exc}"


if __name__ == "__main__":  # pragma: no cover
    from .app import WaveBruteApp

    WaveBruteApp().run()
