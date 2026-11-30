"""Neo-brutalist Kivy GUI screens for WaveBrute.

Four screens (Scan, Attack, Capture, Report) share one Auditor instance.
All UI uses chunky BrutalistButton/Label with thick borders, dp scaling
for Android/desktop, and dark-theme support. CaptureScreen provides
FileChooser for .cap/.pcap files with automatic simulation fallback.
"""

from typing import Any

from kivy.metrics import dp
from kivy.properties import BooleanProperty, ObjectProperty, StringProperty
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.filechooser import FileChooserListView
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.screenmanager import Screen
from kivy.uix.scrollview import ScrollView

from wavebrute import Auditor


class BrutalistButton(Button):
    """Chunky neo-brutalist button with thick borders and high contrast."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.background_color = (1, 1, 0, 1)  # screaming yellow
        self.color = (0, 0, 0, 1)
        self.font_size = dp(18)
        self.bold = True
        self.size_hint_y = None
        self.height = dp(64)
        self.border = (4, 4, 4, 4)


class BrutalistLabel(Label):
    """Brutalist label with neon pink and heavy font."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.color = (1, 0.0, 0.3, 1)  # neon pink
        self.font_size = dp(18)
        self.bold = True
        self.size_hint_y = None
        self.height = dp(40)


class BaseScreen(Screen):
    """Common base for all screens with theme awareness."""

    auditor = ObjectProperty(None)
    dark_theme = BooleanProperty(False)
    status_text = StringProperty("Ready for audit")

    def build_ui(self) -> None:
        """Override in subclasses."""
        pass

    def update_theme(self, is_dark: bool) -> None:
        """Update canvas and child colors for dark/light neo-brutalist mode."""
        self.dark_theme = is_dark
        if is_dark:
            self.canvas_color = (0.06, 0.06, 0.06, 1)
        else:
            self.canvas_color = (0.98, 0.98, 0.98, 1)

    def on_enter(self) -> None:
        self.build_ui()


class ScanScreen(BaseScreen):
    """Screen for live or simulated network scanning."""

    def build_ui(self) -> None:
        layout = BoxLayout(orientation="vertical", padding=dp(30), spacing=dp(20))
        header = BrutalistLabel(text="SCAN NETWORKS", height=dp(90), font_size=dp(32))
        layout.add_widget(header)

        scan_btn = BrutalistButton(text="START SCAN (SIMULATION)")
        scan_btn.bind(on_release=self.perform_scan)
        layout.add_widget(scan_btn)

        self.status = BrutalistLabel(text=self.status_text, height=dp(50))
        layout.add_widget(self.status)

        scroll = ScrollView()
        self.results_label = BrutalistLabel(
            text="Results appear here...\n(4 simulated networks by default)",
            size_hint_y=None,
        )
        self.results_label.bind(
            texture_size=lambda *x: setattr(self.results_label, "height", self.results_label.texture_size[1])
        )
        scroll.add_widget(self.results_label)
        layout.add_widget(scroll)

        self.add_widget(layout)

    def perform_scan(self, instance: Any) -> None:  # noqa: ARG002
        if not self.auditor:
            self.status_text = "Auditor not set"
            return
        try:
            networks = self.auditor.scan()
            text = f"Found {len(networks)} networks:\n\n"
            for net in networks:
                text += f"• {net.get('ssid', 'Unknown')} | {net.get('encryption', 'OPEN')} | {net.get('signal')} dBm\n"
            self.results_label.text = text
            self.status_text = f"Scan complete — {len(networks)} networks"
        except (RuntimeError, PermissionError, ValueError, OSError) as exc:
            self.status_text = f"Error: {exc}"


class AttackScreen(BaseScreen):
    """Screen for brute-force, PMKID, WPS and prediction simulations."""

    ssid = StringProperty("Cafe_Rouge_FreeWiFi")

    def build_ui(self) -> None:
        layout = BoxLayout(orientation="vertical", padding=dp(30), spacing=dp(15))
        header = BrutalistLabel(text="ATTACK SIMULATOR", height=dp(90), font_size=dp(32))
        layout.add_widget(header)

        for label, callback in (
            ("BRUTE FORCE ATTACK", self.run_brute_force),
            ("PMKID ATTACK", self.run_pmkid),
            ("WPS PIN ATTACK", self.run_wps),
            ("PREDICT PASSWORDS", self.run_predict),
        ):
            btn = BrutalistButton(text=label)
            btn.bind(on_release=callback)
            layout.add_widget(btn)

        self.status = BrutalistLabel(text=self.status_text, height=dp(110))
        layout.add_widget(self.status)
        self.add_widget(layout)

    def run_brute_force(self, instance: Any) -> None:  # noqa: ARG002
        if self.auditor:
            result = self.auditor.simulate_attack(self.ssid, max_attempts=2000)
            outcome = "CRACKED" if result.get("success") else "NO CRACK"
            pw = result.get("password", "—")
            self.status_text = f"{outcome} — {result.get('ssid')} → {pw}"

    def run_pmkid(self, instance: Any) -> None:  # noqa: ARG002
        if self.auditor:
            result = self.auditor.simulate_pmkid_attack(self.ssid, max_attempts=1500)
            outcome = "CRACKED" if result.get("success") else "NO CRACK"
            self.status_text = f"PMKID {outcome} — {result.get('notes', '')[:60]}"

    def run_wps(self, instance: Any) -> None:  # noqa: ARG002
        if self.auditor:
            result = self.auditor.simulate_wps_attack(self.ssid, max_attempts=5000)
            outcome = "SUCCESS" if result.get("success") else "FAILED"
            pin = result.get("pin", "—")
            self.status_text = f"WPS {outcome} — PIN: {pin}"

    def run_predict(self, instance: Any) -> None:  # noqa: ARG002
        if self.auditor:
            preds = self.auditor.predict_passwords(self.ssid, num_predictions=5)
            self.status_text = f"Top predictions: {', '.join(preds)}"


class CaptureScreen(BaseScreen):
    """Screen for uploading and analyzing handshake captures.

    Uses Kivy FileChooser (filtered to capture extensions). Falls back
    to realistic simulation when file is missing.
    """

    def build_ui(self) -> None:
        layout = BoxLayout(orientation="vertical", padding=dp(30), spacing=dp(20))
        header = BrutalistLabel(text="CAPTURE ANALYSIS", height=dp(90), font_size=dp(32))
        layout.add_widget(header)

        upload_btn = BrutalistButton(text="UPLOAD .CAP / .PCAP FILE")
        upload_btn.bind(on_release=self.show_file_chooser)
        layout.add_widget(upload_btn)

        self.status = BrutalistLabel(text=self.status_text, height=dp(140))
        layout.add_widget(self.status)
        self.add_widget(layout)

    def show_file_chooser(self, instance: Any) -> None:  # noqa: ARG002
        content = BoxLayout(orientation="vertical", spacing=dp(10))
        chooser = FileChooserListView(
            filters=["*.cap", "*.pcap", "*.pcapng"],
            path=".",
            size_hint=(1, 0.8),
        )
        content.add_widget(chooser)

        select_btn = BrutalistButton(text="ANALYZE SELECTED CAPTURE")
        select_btn.bind(on_release=lambda x: self._analyze_selected(chooser.selection, popup))
        content.add_widget(select_btn)

        popup = Popup(title="Select Handshake Capture", content=content, size_hint=(0.85, 0.85))
        popup.open()

    def _analyze_selected(self, selection: list[str], popup: Popup) -> None:
        popup.dismiss()
        if not selection:
            self.status_text = "No file selected"
            return
        capfile = selection[0]
        if not self.auditor:
            self.status_text = "Auditor not available"
            return
        try:
            analysis = self.auditor.analyze_handshake(capfile)
            outcome = "4-WAY HANDSHAKE FOUND" if analysis.get("has_handshake") else "NO HANDSHAKE"
            estimate = analysis.get("crack_time_estimate", "N/A")
            self.status_text = f"{outcome}\nEst. crack time: {estimate}\nFile: {analysis.get('file')}"
        except (RuntimeError, PermissionError, ValueError, OSError) as exc:
            self.status_text = f"Analysis failed: {exc}"


class ReportScreen(BaseScreen):
    """Screen for generating PDF, Markdown or HTML reports."""

    def build_ui(self) -> None:
        layout = BoxLayout(orientation="vertical", padding=dp(30), spacing=dp(20))
        header = BrutalistLabel(text="BUILD REPORT", height=dp(90), font_size=dp(32))
        layout.add_widget(header)

        for label, fmt in (
            ("PDF REPORT", "pdf"),
            ("MARKDOWN REPORT", "md"),
            ("HTML REPORT", "html"),
        ):
            btn = BrutalistButton(text=label)
            btn.bind(on_release=lambda x, f=fmt: self.generate_report(f))
            layout.add_widget(btn)

        self.status = BrutalistLabel(text=self.status_text, height=dp(110))
        layout.add_widget(self.status)
        self.add_widget(layout)

    def generate_report(self, fmt: str) -> None:
        if not self.auditor:
            self.status_text = "Auditor not available"
            return
        try:
            path = self.auditor.build_report(title="WaveBrute Audit", format=fmt)
            self.status_text = f"{fmt.upper()} report saved:\n{path}"
        except (ValueError, RuntimeError, OSError) as exc:
            self.status_text = f"Report error: {exc}"
