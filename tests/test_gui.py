"""Headless tests for WaveBrute Kivy GUI."""

from unittest.mock import MagicMock, patch

from wavebrute.auditor import Auditor
from wavebrute.gui.app import WaveBruteApp
from wavebrute.gui.screens import (
    AttackScreen,
    BaseScreen,
    CaptureScreen,
    ReportScreen,
    ScanScreen,
    WaveBruteScreenManager,
)


def test_app_initialization():
    app = WaveBruteApp(dark_theme=False)
    assert app.dark_theme is False
    assert app.title == "WaveBrute"


@patch("wavebrute.gui.app.WaveBruteScreenManager")
def test_app_build(mock_manager):
    app = WaveBruteApp(dark_theme=True)
    with patch("wavebrute.gui.app.BoxLayout") as mock_layout:
        mock_layout.return_value = MagicMock()
        result = app.build()
        assert result is not None
        mock_manager.assert_called_once()


def test_toggle_theme():
    app = WaveBruteApp(dark_theme=False)
    app.manager = MagicMock()
    instance = MagicMock()
    app.toggle_theme(instance)
    assert app.dark_theme is True
    assert instance.text == "LIGHT MODE"
    app.manager.set_theme.assert_called_with(True)


def test_base_screen():
    auditor = Auditor(simulation_mode=True)
    screen = BaseScreen(auditor=auditor, dark_theme=True)
    assert screen.auditor is auditor
    assert screen.dark_theme is True


@patch("wavebrute.gui.screens.BrutalistButton")
@patch("wavebrute.gui.screens.BrutalistLabel")
def test_scan_screen(mock_label, mock_button):
    auditor = MagicMock()
    auditor.scan.return_value = [{"ssid": "TestNet"}]
    screen = ScanScreen(auditor=auditor)
    assert screen.auditor == auditor
    # simulate button press
    screen.do_scan(None)
    auditor.scan.assert_called_once()
    assert "1" in screen.result_label.text


@patch("wavebrute.gui.screens.BrutalistButton")
@patch("wavebrute.gui.screens.BrutalistLabel")
def test_attack_screen(mock_label, mock_button):
    auditor = MagicMock()
    auditor.simulate_attack.return_value = {"success": True, "password": "testpass"}
    auditor.simulate_pmkid_attack.return_value = {"success": True}
    auditor.simulate_wps_attack.return_value = {"success": True, "pin": "12345670"}
    auditor.predict_passwords.return_value = ["password123", "admin2025"]
    screen = AttackScreen(auditor=auditor)
    screen.do_attack(None)
    auditor.simulate_attack.assert_called_once()
    screen.do_pmkid(None)
    auditor.simulate_pmkid_attack.assert_called_once()
    screen.do_wps(None)
    auditor.simulate_wps_attack.assert_called_once()
    screen.do_predict(None)
    auditor.predict_passwords.assert_called_once()


@patch("wavebrute.gui.screens.Popup")
@patch("wavebrute.gui.screens.FileChooserListView")
@patch("wavebrute.gui.screens.BoxLayout")
@patch("wavebrute.gui.screens.BrutalistButton")
@patch("wavebrute.gui.screens.BrutalistLabel")
def test_capture_screen(
    mock_label, mock_button, mock_box, mock_chooser, mock_popup
):
    auditor = MagicMock()
    auditor.analyze_handshake.return_value = {
        "has_handshake": True,
        "crack_time_estimate": "< 30 min",
    }
    screen = CaptureScreen(auditor=auditor)
    # test file selection simulation
    screen.selected_file = "test.cap"
    screen.analyze_capture(None)
    auditor.analyze_handshake.assert_called_with("test.cap")
    assert "found" in screen.result_label.text.lower() or "30 min" in screen.result_label.text


@patch("wavebrute.gui.screens.BrutalistButton")
@patch("wavebrute.gui.screens.BrutalistLabel")
def test_report_screen(mock_label, mock_button):
    auditor = MagicMock()
    auditor.build_report.return_value = "/tmp/report.pdf"
    screen = ReportScreen(auditor=auditor)
    screen.generate_report(None)
    auditor.build_report.assert_called_once()
    assert "report" in screen.result_label.text.lower()


def test_screen_manager():
    auditor = MagicMock()
    manager = WaveBruteScreenManager(auditor=auditor, dark_theme=False)
    assert manager.auditor == auditor
    assert len(manager.screens_dict) == 4
    assert manager.current == "scan"
    manager.set_theme(True)
    assert manager.dark_theme is True
