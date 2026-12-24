"""System notifications for alerts that need the user. Few, short and plain."""
from __future__ import annotations

import html
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from typing import Any, Callable

import prefs

TITLE = "Traffic Watch: something needs a look"
PER_PROGRAM_SEC = 3600
WINDOW_SEC = 600
MAX_IN_WINDOW = 3

_lock = threading.Lock()
_last_by_program: dict[str, float] = {}
_recent: deque[float] = deque()
_tray_send: Callable[[str, str], None] | None = None


def use_tray(send: Callable[[str, str], None] | None) -> None:
    """Windows shows notifications through the tray icon, once there is one."""
    global _tray_send
    _tray_send = send


def _pick(alert: dict[str, Any], now: float) -> str | None:
    """The text to show, or None when it would only repeat or pile up."""
    program = str((alert.get("payload") or {}).get("exe") or (alert.get("payload") or {}).get("process") or "?").lower()
    with _lock:
        if now - _last_by_program.get(program, -PER_PROGRAM_SEC) < PER_PROGRAM_SEC:
            return None
        while _recent and now - _recent[0] > WINDOW_SEC:
            _recent.popleft()
        if len(_recent) > MAX_IN_WINDOW:
            return None
        _recent.append(now)
        _last_by_program[program] = now
        if len(_last_by_program) > 500:
            _last_by_program.clear()
        if len(_recent) > MAX_IN_WINDOW:
            return "Several things need a look. Open Traffic Watch to see them."
    why = alert.get("why") or []
    return f"{alert.get('summary')}." + (f" Why: {why[0]}." if why else "")


def interrupt(alert: dict[str, Any]) -> bool:
    if not prefs.load()["notify"]:
        return False
    text = _pick(alert, time.monotonic())
    return send(TITLE, text) if text else False


def send(title: str, text: str) -> bool:
    """Show one notification. Text is passed as data, never built into a command."""
    title, text = title[:60], text[:240]
    try:
        if _tray_send is not None:
            _tray_send(title, text)
            return True
        if sys.platform == "darwin":
            cmd = [
                "/usr/bin/osascript",
                "-e", "on run argv",
                "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e", "end run",
                title, text,
            ]
        elif sys.platform.startswith("linux") and shutil.which("notify-send"):
            cmd = ["notify-send", "--app-name=Traffic Watch", "--", title, html.escape(text, quote=False)]
        else:
            return False
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception as exc:
        print(f"  Notification failed: {type(exc).__name__}", flush=True)
        return False
