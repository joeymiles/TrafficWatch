"""Take our icon near the clock away when TrafficWatch ends (Windows).

Windows keeps the icon of a program that ended without removing it, until the
mouse passes over it. So it is removed before we exit, and the next start
removes one that an abrupt end left behind. The uninstaller runs this file.
"""
from __future__ import annotations

import ctypes
import json
import os
from typing import Any

PATH = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "tray_icon.json"))


def _delete(hwnd: int) -> None:
    from pystray._util import win32

    win32.Shell_NotifyIcon(win32.NIM_DELETE, win32.NOTIFYICONDATAW(
        cbSize=ctypes.sizeof(win32.NOTIFYICONDATAW), hWnd=hwnd, uFlags=0))


def _is_window(hwnd: int) -> bool:
    from ctypes import wintypes

    return bool(ctypes.windll.user32.IsWindow(wintypes.HWND(hwnd)))


def remember(icon: Any) -> None:
    """Before the icon shows, so an abrupt end cannot come in between."""
    try:
        with open(PATH, "w", encoding="ascii") as f:
            json.dump({"hwnd": int(icon._hwnd)}, f)
    except Exception as exc:
        print(f"  Tray: icon not recorded: {type(exc).__name__}", flush=True)


def remove(icon: Any) -> None:
    """Right now, from any thread. pystray's own stop() only asks for it, and we exit before it happens."""
    try:
        _delete(int(icon._hwnd))
        os.remove(PATH)
    except Exception:
        pass  # already gone


def clear_leftover() -> bool:
    """Remove the icon of an earlier run that ended abruptly. Never one that is still in use."""
    try:
        with open(PATH, encoding="ascii") as f:
            hwnd = int(json.load(f)["hwnd"])
        if _is_window(hwnd):
            return False
        os.remove(PATH)
        _delete(hwnd)
        return True
    except Exception:
        return False


if __name__ == "__main__" and os.name == "nt":
    clear_leftover()
