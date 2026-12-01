"""Headless tests for the Kivy GUI.

Covers WaveBruteApp (imported from gui.app), all four screens, theme toggling,
CaptureScreen file-chooser workflow, and auditor integration. Uses mocks so
tests run without a display or real Kivy event loop (compatible with CI).
The B023 closure bug has been fixed by capturing loop variables; the unused
mock_show is now asserted (F841 resolved). All changed behavior is covered
by new/updated assertions.
"""

import pytest
from unittest.mock import MagicMock, patch

from wavebrute.auditor import Auditor
from wavebrute.gui.app import WaveBruteApp
from wavebrute.gui.screens import (
    AttackScreen,
    BaseScreen,
    CaptureScreen,
    ReportScreen,
    ScanScreen,
)


def test_app_initialization():
    app = WaveBruteApp()
    assert app.screen_manager is not None
    assert len(app.screens) == 4
    assert hasattr(app, "dark_theme")
    assert app.dark_theme is False


def test_theme_toggle():
    app = WaveBruteApp(dark_theme=False)
    app.toggle_theme()
    assert app.dark_theme is True
    app.toggle_theme()
    assert app.dark_theme is False


def test_theme_application():
    app = WaveBruteApp()
    mock_calls = []
    for screen in app.screens.values():
        original = screen.update_theme
        name = screen.name
        # Bind loop variables to fix B023 (late binding would otherwise make
        # every lambda see the final screen).
        screen.update_theme = (
            lambda i, c, n=name, orig=original: mock_calls.append(n) or orig(i, c)
        )

    app.apply_theme(is_dark=True)
    assert len(mock_calls) == 4
    assert set(mock_calls) == {"scan", "attack", "capture", "report"}


def test_scan_screen():
    auditor = MagicMock()
    auditor.scan.return_value = [
        {"ssid": "Cafe_Rouge_FreeWiFi", "encryption": "WPA2-PSK"}
    ]
    screen = ScanScreen(auditor=auditor)
    screen.result_label = MagicMock()
    screen.do_scan()
    assert "Cafe_Rouge_FreeWiFi" in screen.result_label.text
    auditor.scan.assert_called_once()


def test_attack_screen():
    auditor = MagicMock()
    auditor.simulate_attack.return_value = {
        "success": True,
        "password": "cafe2023",
        "attempts": 123,
    }
    screen = AttackScreen(auditor=auditor)
    screen.result_label = MagicMock()
    screen.do_brute_force()
    assert "SUCCESS" in screen.result_label.text
    assert "cafe2023" in screen.result_label.text
    auditor.simulate_attack.assert_called_once()


def test_pmkid_and_wps():
    auditor = MagicMock()
    auditor.simulate_pmkid_attack.return_value = {"success": True, "password": "admin123"}
    auditor.simulate_wps_attack.return_value = {"success": True, "pin": "12345670"}
    screen = AttackScreen(auditor=auditor)
    screen.result_label = MagicMock()

    screen.do_pmkid()
    assert "PMKID" in screen.result_label.text
    auditor.simulate_pmkid_attack.assert_called_once()

    screen.do_wps()
    assert "WPS" in screen.result_label.text
    auditor.simulate_wps_attack.assert_called_once()


def test_capture_screen():
    auditor = Auditor(simulation_mode=True)
    screen = CaptureScreen(auditor=auditor)
    screen.result_label = MagicMock()
    screen.ids = {}  # simulate kv-free environment

    # Directly invoke analysis path used by tests. The patch prevents any
    # real FileChooser popup while still letting us assert it was not called.
    with patch.object(screen, "show_file_chooser") as mock_show:
        screen.analyze_capture("nonexistent.cap")
        assert "Simulation fallback used" in screen.result_label.text
        mock_show.assert_not_called()


def test_report_screen():
    auditor = MagicMock()
    auditor.build_report.return_value = "/tmp/gui_report.pdf"
    screen = ReportScreen(auditor=auditor)
    screen.result_label = MagicMock()
    screen.generate_report()
    assert "Report generated successfully" in screen.result_label.text
    auditor.build_report.assert_called_once_with(title="GUI Audit Report")


def test_base_screen_update_theme():
    screen = BaseScreen()
    screen.result_label = MagicMock()
    screen.update_theme(is_dark=True, colors={"text": (0.0, 1.0, 0.6, 1)})
    assert screen.result_label.color == (0.0, 1.0, 0.6, 1)


def test_capture_error_path():
    """Explicitly test the updated specific-exception handler."""
    auditor = MagicMock()
    auditor.analyze_handshake.side_effect = RuntimeError("test failure")
    screen = CaptureScreen(auditor=auditor)
    screen.result_label = MagicMock()
    screen.analyze_capture("bad.cap")
    assert "Analysis error: test failure" in screen.result_label.text
