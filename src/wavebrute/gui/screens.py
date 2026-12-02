"""Neo-brutalist screens and widgets for the WaveBrute GUI.

All components support light/dark themes, use dp for scalable Android/desktop UI,
and integrate with the shared Auditor instance. Buttons have 4px borders and
64dp minimum height for accessibility.
"""

from __future__ import annotations

from kivy.metrics import dp
from kivy.properties import ObjectProperty
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.filechooser import FileChooserListView
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.screenmanager import Screen, ScreenManager

from ..auditor import Auditor


class BrutalistButton(Button):
    """Thick-bordered, high-contrast button following neo-brutalist design."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.background_color = [0, 0, 0, 0]
        self.color = [0.0, 1.0, 0.6, 1.0]  # lime
        self.font_size = dp(18)
        self.height = dp(64)
        self.size_hint_y = None
        self.bold = True


class BrutalistLabel(Label):
    """Label with brutalist typography and theme-aware coloring."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.font_size = dp(16)
        self.color = [1.0, 1.0, 0.0, 1.0]  # yellow
        self.size_hint_y = None
        self.height = dp(48)


class BaseScreen(Screen):
    """Common base for screens with auditor, theme and result display."""

    auditor = ObjectProperty(None)
    dark_theme = ObjectProperty(False)
    result_label = ObjectProperty(None)

    def __init__(self, auditor: Auditor | None = None, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(**kwargs)
        self.auditor = auditor or Auditor(simulation_mode=True)
        self.dark_theme = dark_theme
        self.layout = BoxLayout(orientation="vertical", padding=dp(20), spacing=dp(15))
        self.result_label = BrutalistLabel(text="Status: ready")
        self.layout.add_widget(self.result_label)
        self.add_widget(self.layout)

    def update_theme(self, dark: bool) -> None:
        self.dark_theme = dark
        # In full implementation this would update canvas colors


class ScanScreen(BaseScreen):
    def __init__(self, auditor: Auditor | None = None, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(auditor=auditor, dark_theme=dark_theme, **kwargs)
        self.layout.clear_widgets()
        title = BrutalistLabel(text="SCAN", font_size=dp(36), color=[1, 0, 0.3, 1])
        self.layout.add_widget(title)
        btn = BrutalistButton(text="SCAN NETWORKS")
        btn.bind(on_press=self.do_scan)
        self.layout.add_widget(btn)
        self.layout.add_widget(self.result_label)

    def do_scan(self, instance) -> None:
        networks = self.auditor.scan()
        self.result_label.text = f"Found {len(networks)} networks in simulation mode."


class AttackScreen(BaseScreen):
    def __init__(self, auditor: Auditor | None = None, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(auditor=auditor, dark_theme=dark_theme, **kwargs)
        self.layout.clear_widgets()
        title = BrutalistLabel(text="ATTACK", font_size=dp(36), color=[1, 0, 0.3, 1])
        self.layout.add_widget(title)
        for text, callback in [
            ("SIMULATE BRUTEFORCE", self.do_attack),
            ("SIMULATE PMKID", self.do_pmkid),
            ("SIMULATE WPS", self.do_wps),
            ("PREDICT PASSWORDS", self.do_predict),
        ]:
            btn = BrutalistButton(text=text)
            btn.bind(on_press=callback)
            self.layout.add_widget(btn)
        self.layout.add_widget(self.result_label)

    def do_attack(self, instance) -> None:
        res = self.auditor.simulate_attack("Cafe_Rouge_FreeWiFi", max_attempts=100)
        status = "CRACKED" if res.get("success") else "no crack"
        self.result_label.text = f"Bruteforce: {status}"

    def do_pmkid(self, instance) -> None:
        res = self.auditor.simulate_pmkid_attack("IoT-Devices")
        status = "CRACKED" if res.get("success") else "no crack"
        self.result_label.text = f"PMKID: {status}"

    def do_wps(self, instance) -> None:
        res = self.auditor.simulate_wps_attack("IoT-Devices")
        status = "CRACKED" if res.get("success") else "no crack"
        pin = res.get("pin", "")
        self.result_label.text = f"WPS: {status} PIN={pin}"

    def do_predict(self, instance) -> None:
        preds = self.auditor.predict_passwords("Cafe_Rouge_FreeWiFi", 5)
        self.result_label.text = f"Top AI preds: {preds[0] if preds else 'none'}"


class CaptureScreen(BaseScreen):
    def __init__(self, auditor: Auditor | None = None, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(auditor=auditor, dark_theme=dark_theme, **kwargs)
        self.layout.clear_widgets()
        title = BrutalistLabel(text="CAPTURE", font_size=dp(36), color=[1, 0, 0.3, 1])
        self.layout.add_widget(title)
        self.selected_file = ""
        upload_btn = BrutalistButton(text="CHOOSE .CAP FILE")
        upload_btn.bind(on_press=self.show_file_chooser)
        self.layout.add_widget(upload_btn)
        analyze_btn = BrutalistButton(text="ANALYZE HANDSHAKE")
        analyze_btn.bind(on_press=self.analyze_capture)
        self.layout.add_widget(analyze_btn)
        self.layout.add_widget(self.result_label)
        self.popup = None
        self.filechooser = None

    def show_file_chooser(self, instance) -> None:
        content = BoxLayout(orientation="vertical", padding=dp(10), spacing=dp(10))
        self.filechooser = FileChooserListView(
            filters=["*.cap", "*.pcap", "*.pcapng"],
            size_hint=(1, 1),
        )
        content.add_widget(self.filechooser)
        select_btn = BrutalistButton(text="SELECT THIS FILE")
        select_btn.bind(on_press=self.load_selected)
        content.add_widget(select_btn)
        self.popup = Popup(
            title="Select Capture File",
            content=content,
            size_hint=(0.8, 0.8),
        )
        self.popup.open()

    def load_selected(self, instance) -> None:
        if self.filechooser and self.filechooser.selection:
            self.selected_file = self.filechooser.selection[0]
            self.result_label.text = f"Loaded: {self.selected_file.split('/')[-1]}"
        if self.popup:
            self.popup.dismiss()

    def analyze_capture(self, instance) -> None:
        if not self.selected_file:
            self.result_label.text = "No file selected - using simulation fallback"
            analysis = self.auditor.analyze_handshake("demo.cap")
            self.result_label.text = f"Sim analysis: {analysis.get('crack_time_estimate', 'N/A')}"
            return
        analysis = self.auditor.analyze_handshake(self.selected_file)
        self.result_label.text = (
            f"Handshake {'found' if analysis.get('has_handshake') else 'not found'}. "
            f"Est crack time: {analysis.get('crack_time_estimate', 'N/A')}"
        )


class ReportScreen(BaseScreen):
    def __init__(self, auditor: Auditor | None = None, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(auditor=auditor, dark_theme=dark_theme, **kwargs)
        self.layout.clear_widgets()
        title = BrutalistLabel(text="REPORT", font_size=dp(36), color=[1, 0, 0.3, 1])
        self.layout.add_widget(title)
        btn = BrutalistButton(text="BUILD PDF REPORT")
        btn.bind(on_press=self.generate_report)
        self.layout.add_widget(btn)
        self.layout.add_widget(self.result_label)

    def generate_report(self, instance) -> None:
        path = self.auditor.build_report("GUI Test Audit")
        self.result_label.text = f"Report generated: {path}"


class WaveBruteScreenManager(ScreenManager):
    """Screen manager that owns the four screens and theme logic."""

    auditor = ObjectProperty(None)

    def __init__(self, auditor: Auditor | None = None, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(**kwargs)
        self.auditor = auditor or Auditor(simulation_mode=True)
        self.dark_theme = dark_theme
        self.screens_dict = {}
        for name, cls in [
            ("scan", ScanScreen),
            ("attack", AttackScreen),
            ("capture", CaptureScreen),
            ("report", ReportScreen),
        ]:
            screen = cls(
                auditor=self.auditor,
                dark_theme=self.dark_theme,
                name=name,
            )
            self.screens_dict[name] = screen
            self.add_widget(screen)
        self.current = "scan"

    def set_theme(self, dark_theme: bool) -> None:
        self.dark_theme = dark_theme
        for screen in self.screens_dict.values():
            if hasattr(screen, "update_theme"):
                screen.update_theme(dark_theme)
