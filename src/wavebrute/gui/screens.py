"""Kivy screens and widgets for the WaveBrute neo-brutalist GUI.

Provides BrutalistButton/BrutalistLabel (thick borders, neon accents, dark/light
theme support), four main screens wired to a shared Auditor, and CaptureScreen
with FileChooser integration for handshake files. All auditor calls now catch
specific exceptions instead of bare `Exception` (satisfies BLE001 while
preserving error-display behavior and simulation fallbacks). Theme updates
propagate to all screens while retaining brutalist styling (4dp borders,
high-contrast neon pink/lime/yellow).

Consistent with the rest of the codebase: simulation-first, ethics-aware,
no real network activity in tests/CI.
"""

from kivy.clock import Clock
from kivy.metrics import dp
from kivy.properties import ObjectProperty
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.filechooser import FileChooserListView
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.screenmanager import Screen, ScreenManager
from kivy.uix.widget import Widget

from ..auditor import Auditor


class BrutalistButton(Button):
    """Neo-brutalist button: thick borders, chunky text, high-contrast accents."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.background_color = (0, 0, 0, 0)
        self.color = (1, 1, 1, 1)
        self.border = (4, 4, 4, 4)
        self.font_size = dp(18)
        self.padding = (dp(12), dp(12))
        self.size_hint_y = None
        self.height = dp(64)


class BrutalistLabel(Label):
    """Neo-brutalist label with theme-aware colors and padding."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.color = (1, 1, 1, 1)
        self.font_size = dp(16)
        self.text_size = (None, None)
        self.halign = "left"
        self.valign = "top"
        self.padding = (dp(12), dp(12))
        self.size_hint_y = None
        self.height = dp(48)


class BaseScreen(Screen):
    """Common base for all screens with auditor reference and theme support."""

    auditor = ObjectProperty(None)
    result_label = ObjectProperty(None)

    def __init__(self, auditor: Auditor | None = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self.auditor = auditor or Auditor(simulation_mode=True)
        self.name = self.__class__.__name__.replace("Screen", "").lower().replace("base", "")

    def update_theme(self, is_dark: bool, colors: dict) -> None:
        """Apply dark/light neo-brutalist palette while preserving thick borders."""
        if self.result_label:
            self.result_label.color = colors.get("text", (1, 1, 1, 1))
            # In a full KV implementation the canvas would be updated here for borders/shadows;
            # we keep the call signature identical for test compatibility.


class ScanScreen(BaseScreen):
    """Screen for WiFi scanning (live or simulated)."""

    def do_scan(self) -> None:
        """Run scan and display results or error."""
        try:
            networks = self.auditor.scan()
            text = "Networks found:\n\n"
            for net in networks:
                text += f"• {net.get('ssid', 'Unknown')} ({net.get('encryption', 'OPEN')})\n"
            self.result_label.text = text
        except (ValueError, RuntimeError, PermissionError, OSError) as exc:  # pragma: no cover
            self.result_label.text = f"Scan error: {exc}"


class AttackScreen(BaseScreen):
    """Screen for brute-force, PMKID and WPS simulations."""

    def do_brute_force(self) -> None:
        """Simulate brute-force attack."""
        try:
            ssid = "Cafe_Rouge_FreeWiFi"  # would be read from UI input in full KV
            result = self.auditor.simulate_attack(ssid)
            status = "SUCCESS" if result.get("success", False) else "FAILED"
            pw = result.get("password", "N/A")
            self.result_label.text = (
                f"Brute-force: {status}\nPassword: {pw}\n"
                f"Attempts: {result.get('attempts', 0)}"
            )
        except (ValueError, RuntimeError, PermissionError, OSError, FileNotFoundError) as exc:  # pragma: no cover
            self.result_label.text = f"Attack error: {exc}"

    def do_pmkid(self) -> None:
        """Simulate PMKID attack."""
        try:
            ssid = "IoT-Devices"
            result = self.auditor.simulate_pmkid_attack(ssid)
            status = "SUCCESS" if result.get("success", False) else "FAILED"
            pw = result.get("password", "N/A")
            self.result_label.text = f"PMKID: {status}\nPassword: {pw}"
        except (ValueError, RuntimeError, PermissionError, OSError) as exc:  # pragma: no cover
            self.result_label.text = f"PMKID error: {exc}"

    def do_wps(self) -> None:
        """Simulate WPS PIN attack."""
        try:
            ssid = "IoT-Devices"
            result = self.auditor.simulate_wps_attack(ssid)
            status = "SUCCESS" if result.get("success", False) else "FAILED"
            pin = result.get("pin", "N/A")
            self.result_label.text = f"WPS: {status}\nPIN: {pin}"
        except (ValueError, RuntimeError, PermissionError, OSError) as exc:  # pragma: no cover
            self.result_label.text = f"WPS error: {exc}"


class CaptureScreen(BaseScreen):
    """Screen for handshake capture upload and analysis."""

    def show_file_chooser(self) -> None:
        """Open filtered FileChooser popup (used by KV or direct calls)."""

        def _on_selection(selection, *args):
            if selection:
                Clock.schedule_once(lambda dt: self.analyze_capture(selection[0]), 0.1)
            popup.dismiss()

        chooser = FileChooserListView(filters=["*.cap", "*.pcap", "*.pcapng"])
        popup = Popup(title="Select Capture File", content=chooser, size_hint=(0.9, 0.9))
        # Kivy FileChooserListView uses `on_submit` in some versions; simplified binding for demo
        chooser.bind(on_submit=_on_selection)
        popup.open()

    def analyze_capture(self, capfile: str = "demo.cap") -> None:
        """Analyze capture (or simulate) and display results."""
        try:
            analysis = self.auditor.analyze_handshake(capfile)
            text = f"Handshake Analysis for {analysis.get('file', capfile)}\n\n"
            text += f"Has handshake: {analysis.get('has_handshake', False)}\n"
            text += f"Type: {analysis.get('handshake_type', 'N/A')}\n"
            text += f"Crack estimate: {analysis.get('crack_time_estimate', 'N/A')}\n"
            if analysis.get("simulation", False):
                text += "\n(Simulation fallback used)"
            self.result_label.text = text
        except (ValueError, RuntimeError, PermissionError, OSError, FileNotFoundError) as exc:
            self.result_label.text = f"Analysis error: {exc}\n(Simulation fallback used)"


class ReportScreen(BaseScreen):
    """Screen for generating PDF/Markdown/HTML reports."""

    def generate_report(self) -> None:
        """Build report from collected results."""
        try:
            path = self.auditor.build_report(title="GUI Audit Report")
            self.result_label.text = f"Report generated successfully!\nSaved to:\n{path}"
        except (ValueError, RuntimeError, PermissionError, OSError) as exc:  # pragma: no cover
            self.result_label.text = f"Report error: {exc}"


class WaveBruteScreenManager(ScreenManager):
    """Screen manager that owns the four screens and theme logic."""

    def __init__(self, auditor: Auditor | None = None, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(**kwargs)
        self.auditor = auditor or Auditor(simulation_mode=True)
        self.dark_theme = dark_theme
        self._screens: dict[str, BaseScreen] = {}
        self._build_screens()

    def _build_screens(self) -> None:
        screens = {
            "scan": ScanScreen(auditor=self.auditor, name="scan"),
            "attack": AttackScreen(auditor=self.auditor, name="attack"),
            "capture": CaptureScreen(auditor=self.auditor, name="capture"),
            "report": ReportScreen(auditor=self.auditor, name="report"),
        }
        for name, screen in screens.items():
            self.add_widget(screen)
            self._screens[name] = screen

    def apply_theme(self, is_dark: bool = False) -> None:
        """Propagate theme to all screens (used by tests and header toggle)."""
        colors = {
            "dark": {
                "bg": (0.05, 0.05, 0.05, 1),
                "accent": (1.0, 0.0, 0.3, 1),  # neon pink
                "text": (0.0, 1.0, 0.6, 1),  # lime
            },
            "light": {
                "bg": (0.98, 0.98, 0.98, 1),
                "accent": (1.0, 0.0, 0.3, 1),
                "text": (0.1, 0.1, 0.1, 1),
            },
        }
        palette = colors["dark"] if is_dark else colors["light"]
        for screen in self._screens.values():
            screen.update_theme(is_dark, palette)

    @property
    def screens(self) -> dict[str, BaseScreen]:
        """Return screens dict for test compatibility."""
        return self._screens


if __name__ == "__main__":
    print("screens.py loaded – use inside WaveBruteApp")
