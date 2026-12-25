"""Clipboard helper to sanitise copied text before pasting into AI models."""

import sys
import time
from typing import Optional

from promptshield.redactor import Redactor


class ClipboardError(Exception):
    """The clipboard could not be read or updated, so it may still hold a secret."""


CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
HWND_MESSAGE = -3
# Another program may hold the clipboard for a moment; together about one second.
OPEN_ATTEMPTS = 20
OPEN_DELAY_SECONDS = 0.05
# Writes only when the read and the redaction both succeeded.
LINUX_PIPE = (
    "text=$(xclip -o -selection clipboard) && "
    "clean=$(printf '%s' \"$text\" | promptshield redact) && "
    "printf '%s' \"$clean\" | xclip -selection clipboard"
)
UNSUPPORTED_MESSAGE = (
    "clip does not work on this system: on X11 and similar the clipboard is dropped when the "
    f"program ends. Use: {LINUX_PIPE}"
)


def _windows_clipboard_api():
    """Return user32 and kernel32 with types declared, so 64-bit handles are not cut short."""
    import ctypes
    from ctypes import wintypes

    # Own library objects, so the declarations stay invisible to other ctypes users.
    user32 = ctypes.WinDLL("user32")
    kernel32 = ctypes.WinDLL("kernel32")
    create_window = (
        [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        + [ctypes.c_int] * 4
        + [wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    )
    for function, restype, argtypes in (
        (kernel32.GlobalAlloc, wintypes.HGLOBAL, [wintypes.UINT, ctypes.c_size_t]),
        (kernel32.GlobalLock, wintypes.LPVOID, [wintypes.HGLOBAL]),
        (kernel32.GlobalUnlock, wintypes.BOOL, [wintypes.HGLOBAL]),
        (kernel32.GlobalFree, wintypes.HGLOBAL, [wintypes.HGLOBAL]),
        (user32.CreateWindowExW, wintypes.HWND, create_window),
        (user32.DestroyWindow, wintypes.BOOL, [wintypes.HWND]),
        (user32.OpenClipboard, wintypes.BOOL, [wintypes.HWND]),
        (user32.CloseClipboard, wintypes.BOOL, []),
        (user32.EmptyClipboard, wintypes.BOOL, []),
        (user32.IsClipboardFormatAvailable, wintypes.BOOL, [wintypes.UINT]),
        (user32.GetClipboardData, wintypes.HANDLE, [wintypes.UINT]),
        (user32.SetClipboardData, wintypes.HANDLE, [wintypes.UINT, wintypes.HANDLE]),
    ):
        function.restype = restype
        function.argtypes = argtypes
    return user32, kernel32


def _open_clipboard(user32, owner) -> None:
    for _ in range(OPEN_ATTEMPTS):
        if user32.OpenClipboard(owner):
            return
        time.sleep(OPEN_DELAY_SECONDS)
    raise ClipboardError("Cannot open the clipboard: another program is holding it.")


def _windows_get() -> Optional[str]:
    import ctypes

    user32, kernel32 = _windows_clipboard_api()
    _open_clipboard(user32, None)
    try:
        # GetClipboardData also returns nothing when it fails, so ask for the format first.
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return None
        h_data = user32.GetClipboardData(CF_UNICODETEXT)
        if not h_data:
            raise ClipboardError("Cannot read the clipboard.")
        p_data = kernel32.GlobalLock(h_data)
        if not p_data:
            raise ClipboardError("Cannot read the clipboard.")
        try:
            return ctypes.c_wchar_p(p_data).value
        finally:
            kernel32.GlobalUnlock(h_data)
    finally:
        user32.CloseClipboard()


def _windows_set(text: str) -> None:
    import ctypes

    user32, kernel32 = _windows_clipboard_api()
    text_bytes = (text + "\0").encode("utf-16le")
    h_mem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(text_bytes))
    if not h_mem:
        raise ClipboardError("Cannot allocate clipboard memory.")
    try:
        p_mem = kernel32.GlobalLock(h_mem)
        if not p_mem:
            raise ClipboardError("Cannot lock clipboard memory.")
        try:
            ctypes.memmove(p_mem, text_bytes, len(text_bytes))
        finally:
            kernel32.GlobalUnlock(h_mem)

        # SetClipboardData fails after EmptyClipboard unless a window owns the clipboard.
        owner = user32.CreateWindowExW(
            0, "STATIC", None, 0, 0, 0, 0, 0, HWND_MESSAGE, None, None, None
        )
        if not owner:
            raise ClipboardError("Cannot create the clipboard owner window.")
        try:
            _open_clipboard(user32, owner)
            try:
                if not user32.EmptyClipboard():
                    raise ClipboardError("Cannot empty the clipboard.")
                if not user32.SetClipboardData(CF_UNICODETEXT, h_mem):
                    raise ClipboardError("Cannot write the clipboard.")
                h_mem = None  # Windows owns the memory now.
            finally:
                user32.CloseClipboard()
        finally:
            user32.DestroyWindow(owner)
    finally:
        if h_mem:
            kernel32.GlobalFree(h_mem)


def _tk_get() -> Optional[str]:
    import tkinter as tk

    root = tk.Tk()
    try:
        root.withdraw()
        try:
            return root.clipboard_get()
        except tk.TclError as e:
            # Tk's wording for an empty clipboard and for content that is not text.
            if "selection doesn't exist or form" in str(e):
                return None
            raise
    finally:
        root.destroy()


def _tk_set(text: str) -> None:
    import tkinter as tk

    root = tk.Tk()
    try:
        root.withdraw()
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
    finally:
        root.destroy()


def get_clipboard_text() -> Optional[str]:
    """Retrieve clipboard text, or None without any; raise ClipboardError if unreadable."""
    if sys.platform not in ("win32", "darwin"):
        raise ClipboardError(UNSUPPORTED_MESSAGE)
    try:
        return _windows_get() if sys.platform == "win32" else _tk_get()
    except ClipboardError:
        raise
    except Exception as e:
        raise ClipboardError("Cannot read the clipboard.") from e


def set_clipboard_text(text: str) -> bool:
    """Put text on the system clipboard, returning False if it may not be there."""
    try:
        if sys.platform == "win32":
            _windows_set(text)
        elif sys.platform == "darwin":
            _tk_set(text)
        else:
            return False
    except Exception:
        return False
    return True


def sanitise_clipboard(session_id: Optional[str] = None) -> int:
    """Sanitise whatever is currently copied on the system clipboard."""
    text = get_clipboard_text()
    if not text:
        sys.stderr.write("Clipboard is empty or contains non-text data.\n")
        return 0

    redactor = Redactor()
    result = redactor.redact(text, session_id=session_id)

    if not result.findings:
        sys.stderr.write("Clipboard clean: No sensitive tokens detected.\n")
        return 0

    success = set_clipboard_text(result.sanitised_text)
    if success:
        sys.stderr.write(
            f"PromptShield: Sanitised {len(result.findings)} sensitive token(s) on your clipboard!\n"
        )
        return len(result.findings)
    else:
        raise ClipboardError(
            "Failed to update clipboard. It may still hold the unsanitised text, or be empty."
        )
