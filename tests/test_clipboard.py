"""Unit tests for the clipboard sanitiser."""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from promptshield import clipboard
from promptshield.cli import main
from promptshield.clipboard import sanitise_clipboard

# Runs in its own process on a window station it creates, so the real clipboard is never touched.
PRIVATE_STATION = """
import contextlib, ctypes, io, os, sys, threading, uuid
from ctypes import wintypes
user32 = ctypes.WinDLL("user32")
for name, restype, argtypes in (
    ("CreateWindowStationW", wintypes.HANDLE, [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]),
    ("SetProcessWindowStation", wintypes.BOOL, [wintypes.HANDLE]),
    ("GetProcessWindowStation", wintypes.HANDLE, []),
    ("GetUserObjectInformationW", wintypes.BOOL, [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]),
    ("CreateDesktopW", wintypes.HANDLE, [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]),
    ("SetThreadDesktop", wintypes.BOOL, [wintypes.HANDLE]),
    ("CreateWindowExW", wintypes.HWND, [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD] + [ctypes.c_int] * 4 + [wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]),
    ("DestroyWindow", wintypes.BOOL, [wintypes.HWND]),
    ("OpenClipboard", wintypes.BOOL, [wintypes.HWND]),
    ("CloseClipboard", wintypes.BOOL, []),
):
    function = getattr(user32, name)
    function.restype, function.argtypes = restype, argtypes
station_name = "promptshield-test-" + uuid.uuid4().hex
# 1 is CWF_CREATE_ONLY: an existing station, and so an existing clipboard, is never opened.
station = user32.CreateWindowStationW(station_name, 1, 0x37F, None)
if not station or not user32.SetProcessWindowStation(station):
    sys.exit("no private window station")
buffer = ctypes.create_unicode_buffer(256)
user32.GetUserObjectInformationW(user32.GetProcessWindowStation(), 2, buffer, ctypes.sizeof(buffer), None)
if buffer.value != station_name:
    sys.exit("not on the private window station")
desktop = user32.CreateDesktopW("test", None, None, 0, 0x10000000, None)
if not desktop or not user32.SetThreadDesktop(desktop):
    sys.exit("no private desktop")
sys.modules["tkinter"] = None  # Tk crashes on such a station.
from promptshield import clipboard
from promptshield.cli import main

text = "Gr\\u00fc\\u00dfe \\U0001f600"
if not clipboard.set_clipboard_text(text):
    sys.exit("write failed")
if clipboard.get_clipboard_text() != text:
    sys.exit("read differs")


def hold(opened, release, seconds):
    user32.SetThreadDesktop(desktop)
    window = user32.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, wintypes.HWND(-3), None, None, None)
    if window and user32.OpenClipboard(window):
        opened.set()
        release.wait(seconds)
        user32.CloseClipboard()
    user32.DestroyWindow(window)


def clip_while_held(seconds):
    opened, release = threading.Event(), threading.Event()
    holder = threading.Thread(target=hold, args=(opened, release, seconds))
    holder.start()
    if not opened.wait(10):
        sys.exit("holder could not open the clipboard")
    errors = io.StringIO()
    with contextlib.redirect_stderr(errors):
        code = main(["clip"])
    release.set()
    holder.join()
    return code, errors.getvalue()


secret = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
if not clipboard.set_clipboard_text(secret):
    sys.exit("write failed")
code, errors = clip_while_held(30)
if code != 2 or clipboard.get_clipboard_text() != secret:
    sys.exit(f"busy: exit {code}: {errors}")
code, errors = clip_while_held(0.2)
if code != 0 or clipboard.get_clipboard_text() != "[GITHUB_TOKEN_1]":
    sys.exit(f"busy then free: exit {code}: {errors}")
"""

SECRET = "Secret key: sk-ant-api03-abcdef1234567890123456789012345678901234"


class FakeTclError(Exception):
    pass


def fake_tk(**behaviour):
    tk = MagicMock()
    tk.TclError = FakeTclError
    for name, effect in behaviour.items():
        getattr(tk.Tk.return_value, name).side_effect = effect
    return tk


@contextlib.contextmanager
def fake_backends(platform, tk, fake_ctypes=None):
    """Replace both backends, so that no test here can reach the real clipboard."""
    fake_ctypes = fake_ctypes or MagicMock()
    modules = {"tkinter": tk, "ctypes": fake_ctypes}
    with patch.dict(sys.modules, modules), patch("sys.platform", platform), patch("time.sleep"):
        yield fake_ctypes.WinDLL.return_value


class TestClipboard(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "uses the Windows clipboard API")
    def test_windows_clipboard_on_a_private_station(self):
        run = subprocess.run(  # noqa: S603
            [sys.executable, "-B", "-c", PRIVATE_STATION],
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
    @patch("sys.platform", "darwin")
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
        with fake_backends("win32", None, fake):
            self.assertFalse(clipboard.set_clipboard_text("text"))
        fake.WinDLL.return_value.SetClipboardData.assert_called_once()

    def clip(self):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            code = main(["clip"])
        return code, stderr.getvalue()

    def test_clip_reports_a_busy_windows_clipboard(self):
        # Tk would answer a busy clipboard with this error, which must not be consulted.
        tk = fake_tk(clipboard_get=FakeTclError("clipboard cannot be opened"))
        fake = MagicMock()
        fake.WinDLL.return_value.OpenClipboard.return_value = 0
        with fake_backends("win32", tk, fake) as api:
            code, err = self.clip()
        self.assertEqual(code, 2, err)
        self.assertGreater(api.OpenClipboard.call_count, 1)

    def test_windows_write_does_not_trust_tk(self):
        fake = MagicMock()
        fake.WinDLL.return_value.OpenClipboard.return_value = 0
        with fake_backends("win32", fake_tk(), fake):
            self.assertFalse(clipboard.set_clipboard_text("text"))

    def test_windows_write_opens_with_an_owner_window(self):
        with fake_backends("win32", None) as api:
            api.CreateWindowExW.return_value = 4711
            self.assertTrue(clipboard.set_clipboard_text("text"))
        api.OpenClipboard.assert_called_once_with(4711)
        api.DestroyWindow.assert_called_once_with(4711)
        api.GlobalFree.assert_not_called()

    def test_windows_write_frees_the_memory_windows_did_not_take(self):
        for name, break_it in (
            ("copy", lambda c: setattr(c.memmove, "side_effect", OSError("copy"))),
            ("empty", lambda c: setattr(c.WinDLL.return_value.EmptyClipboard, "return_value", 0)),
            ("open", lambda c: setattr(c.WinDLL.return_value.OpenClipboard, "return_value", 0)),
            ("window", lambda c: setattr(c.WinDLL.return_value.CreateWindowExW, "return_value", 0)),
        ):
            fake = MagicMock()
            break_it(fake)
            with self.subTest(name=name), fake_backends("win32", None, fake) as api:
                self.assertFalse(clipboard.set_clipboard_text("text"))
                api.GlobalFree.assert_called_once()

    def test_failed_write_does_not_claim_the_old_text_survived(self):
        fake = MagicMock()
        fake.WinDLL.return_value.SetClipboardData.return_value = 0
        fake.c_wchar_p.return_value.value = SECRET
        with fake_backends("win32", None, fake):
            code, err = self.clip()
        self.assertEqual(code, 2, err)
        self.assertIn("or be empty", err)

    def test_tk_tells_a_failure_from_an_empty_clipboard(self):
        empty = 'CLIPBOARD selection doesn\'t exist or form "STRING" not defined'
        with fake_backends("darwin", fake_tk(clipboard_get=FakeTclError(empty))):
            self.assertIsNone(clipboard.get_clipboard_text())
        for message in ("selection owner didn't respond", "clipboard cannot be opened"):
            tk = fake_tk(clipboard_get=FakeTclError(message))
            with self.subTest(message=message), fake_backends("darwin", tk):
                with self.assertRaises(clipboard.ClipboardError):
                    clipboard.get_clipboard_text()

    def test_clip_refuses_where_the_clipboard_dies_with_it(self):
        tk = fake_tk()
        tk.Tk.return_value.clipboard_get.return_value = SECRET
        with fake_backends("linux", tk):
            code, err = self.clip()
            self.assertEqual(code, 2, err)
            self.assertIn("xclip -o -selection clipboard", err)
            self.assertIn("promptshield redact", err)
            self.assertFalse(clipboard.set_clipboard_text("text"))
        tk.Tk.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "needs a POSIX shell")
    def test_linux_pipe_writes_only_after_reading_and_redacting(self):
        pipe = clipboard.UNSUPPORTED_MESSAGE.split("Use: ")[1]
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        clip = folder / "clip"

        def tool(name, body):
            (folder / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
            (folder / name).chmod(0o755)

        for read, redact, expected in (
            (1, "cat", "old secret"),
            (0, "exit 2", "old secret"),
            (0, "tr a-z A-Z", "OLD SECRET"),
        ):
            with self.subTest(read=read, redact=redact):
                clip.write_text("old secret", encoding="utf-8")
                # A read that fails prints nothing, as xclip does.
                output = f"cat '{clip}'" if not read else f"exit {read}"
                tool(
                    "xclip",
                    # The writer reads all its input before it replaces the clipboard, as xclip does.
                    f'for a; do [ "$a" = -o ] && {{ {output}; exit; }}; done\n'
                    f"data=$(cat); printf %s \"$data\" > '{clip}'",
                )
                tool("promptshield", redact)
                env = {"PATH": f"{folder}{os.pathsep}/usr/bin{os.pathsep}/bin"}
                subprocess.run(["/bin/sh", "-c", pipe], env=env, capture_output=True)  # noqa: S603
                self.assertEqual(clip.read_text("utf-8"), expected)

    def test_clipboard_error_is_exported(self):
        import promptshield

        self.assertIs(getattr(promptshield, "ClipboardError", None), clipboard.ClipboardError)
        self.assertIn("ClipboardError", promptshield.__all__)

    @patch("promptshield.clipboard.sanitise_clipboard", return_value=1)
    def test_cli_clip_dispatch(self, mock_sanitise):
        code = main(["clip", "--session", "test_clip_session"])
        self.assertEqual(code, 0)
        mock_sanitise.assert_called_once_with(session_id="test_clip_session")


if __name__ == "__main__":
    unittest.main()
