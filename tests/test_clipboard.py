"""Unit tests for the clipboard sanitiser."""

import io
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from promptshield import clipboard
from promptshield.cli import main
from promptshield.clipboard import sanitise_clipboard

# Runs in its own process on a private window station, so the real clipboard is never touched.
PRIVATE_ROUND_TRIP = """
import ctypes, sys
from ctypes import wintypes
user32 = ctypes.WinDLL("user32")
user32.CreateWindowStationW.restype = wintypes.HANDLE
user32.CreateWindowStationW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
user32.SetProcessWindowStation.argtypes = [wintypes.HANDLE]
if not user32.SetProcessWindowStation(user32.CreateWindowStationW(None, 0, 0x37F, None)):
    sys.exit("no private window station")
sys.modules["tkinter"] = None  # Tk crashes on such a station.
from promptshield import clipboard
text = "Gr\\u00fc\\u00dfe \\U0001f600"
if not clipboard.set_clipboard_text(text):
    sys.exit("write failed")
if clipboard.get_clipboard_text() != text:
    sys.exit("read differs")
"""


class TestClipboard(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "uses the Windows clipboard API")
    def test_windows_fallback_round_trip(self):
        run = subprocess.run(  # noqa: S603
            [sys.executable, "-B", "-c", PRIVATE_ROUND_TRIP],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(run.returncode, 0, run.stderr)

    @patch("promptshield.clipboard.get_clipboard_text", return_value=None)
    def test_sanitise_clipboard_empty(self, mock_get):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            count = sanitise_clipboard()
        self.assertEqual(count, 0)
        self.assertIn("Clipboard is empty", stderr.getvalue())

    @patch(
        "promptshield.clipboard.get_clipboard_text", return_value="Just a normal public message."
    )
    def test_sanitise_clipboard_clean(self, mock_get):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            count = sanitise_clipboard()
        self.assertEqual(count, 0)
        self.assertIn("Clipboard clean", stderr.getvalue())

    @patch("promptshield.clipboard.set_clipboard_text", return_value=True)
    @patch(
        "promptshield.clipboard.get_clipboard_text",
        return_value="Secret key: sk-ant-api03-abcdef1234567890123456789012345678901234",
    )
    def test_sanitise_clipboard_dirty(self, mock_get, mock_set):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            count = sanitise_clipboard()
        self.assertEqual(count, 1)
        mock_set.assert_called_once()
        sanitised_arg = mock_set.call_args[0][0]
        self.assertNotIn("sk-ant-api03-", sanitised_arg)
        self.assertIn("[ANTHROPIC_KEY_1]", sanitised_arg)
        self.assertIn("Sanitised 1 sensitive token(s)", stderr.getvalue())

    @patch("promptshield.clipboard.set_clipboard_text", return_value=False)
    @patch(
        "promptshield.clipboard.get_clipboard_text",
        return_value="Secret key: sk-ant-api03-abcdef1234567890123456789012345678901234",
    )
    def test_sanitise_clipboard_set_failure(self, mock_get, mock_set):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            with self.assertRaisesRegex(clipboard.ClipboardError, "Failed to update clipboard"):
                sanitise_clipboard()

    @patch("promptshield.clipboard.set_clipboard_text", return_value=False)
    @patch(
        "promptshield.clipboard.get_clipboard_text",
        return_value="Secret key: sk-ant-api03-abcdef1234567890123456789012345678901234",
    )
    def test_cli_clip_set_failure(self, mock_get, mock_set):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            code = main(["clip"])
        self.assertEqual(code, 2)
        self.assertIn("Failed to update clipboard", stderr.getvalue())

    # A None entry makes the import fail, so neither clipboard backend is available.
    @patch.dict(sys.modules, {"tkinter": None, "ctypes": None})
    def test_cli_clip_unreadable_clipboard(self):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            code = main(["clip"])
        self.assertEqual(code, 2)
        self.assertIn("Cannot read the clipboard", stderr.getvalue())

    def test_set_clipboard_reports_a_refused_write(self):
        fake = MagicMock()
        fake.WinDLL.return_value.SetClipboardData.return_value = 0
        with patch.dict(sys.modules, {"tkinter": None, "ctypes": fake}):
            self.assertFalse(clipboard.set_clipboard_text("text"))
        fake.WinDLL.return_value.SetClipboardData.assert_called_once()

    @patch("promptshield.clipboard.sanitise_clipboard", return_value=1)
    def test_cli_clip_dispatch(self, mock_sanitise):
        code = main(["clip", "--session", "test_clip_session"])
        self.assertEqual(code, 0)
        mock_sanitise.assert_called_once_with(session_id="test_clip_session")


if __name__ == "__main__":
    unittest.main()
