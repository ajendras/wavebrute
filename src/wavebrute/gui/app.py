"""Main entrypoint for the WaveBrute neo-brutalist Kivy GUI."""

from __future__ import annotations

from kivy.app import App
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.screenmanager import ScreenManager
from kivy.uix.widget import Widget

from ..auditor import Auditor
from .screens import BrutalistButton, BrutalistLabel, WaveBruteScreenManager


class WaveBruteApp(App):
    """Neo-brutalist App with header and theme toggle."""

    def __init__(self, dark_theme: bool = False, **kwargs) -> None:
        super().__init__(**kwargs)
        self.dark_theme = dark_theme
        self.title = "WaveBrute"
        self.manager: ScreenManager | None = None

    def build(self):
        root = BoxLayout(orientation="vertical")

        # Brutalist header
        header = BoxLayout(
            orientation="horizontal",
            size_hint_y=None,
            height=dp(70),
            padding=dp(10),
            spacing=dp(20),
        )
        title = BrutalistLabel(
            text="WAVEBRUTE",
            font_size=dp(26),
            color=(0.2, 1.0, 0.6, 1.0),  # lime
        )
        header.add_widget(title)
        header.add_widget(Widget())  # flexible spacer
        toggle_btn = BrutalistButton(text="TOGGLE THEME")
        toggle_btn.bind(on_press=self.toggle_theme)
        header.add_widget(toggle_btn)

        root.add_widget(header)

        self.manager = WaveBruteScreenManager(
            auditor=Auditor(simulation_mode=True), dark_theme=self.dark_theme
        )
        root.add_widget(self.manager)
        return root

    def toggle_theme(self, instance: BrutalistButton) -> None:
        """Toggle between light and dark neo-brutalist themes."""
        self.dark_theme = not self.dark_theme
        if self.manager:
            self.manager.set_theme(self.dark_theme)
        instance.text = "LIGHT MODE" if self.dark_theme else "DARK MODE"


if __name__ == "__main__":
    from kivy.core.window import Window
    Window.size = (800, 600)
    WaveBruteApp().run()
