"""Small yes/no choices kept in data/prefs.json."""
from __future__ import annotations

import json
import os
import threading

DATA_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
PATH = os.path.join(DATA_DIR, "prefs.json")
DEFAULTS = {
    "notify": True,  # system notifications for alerts that need the user
    "close_to_tray": True,  # keep watching when the window is closed
    "sysmon": False,  # read Sysmon's log through the live helper, if Sysmon is installed
    "tray_told": False,  # the one-time "still watching" note was shown
}

_lock = threading.RLock()


def load() -> dict[str, bool]:
    try:
        with open(PATH, encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    saved = saved if isinstance(saved, dict) else {}
    return {k: saved[k] if isinstance(saved.get(k), bool) else v for k, v in DEFAULTS.items()}


def save(**change: bool) -> dict[str, bool]:
    with _lock:
        now = load()
        now.update({k: v for k, v in change.items() if k in DEFAULTS and isinstance(v, bool)})
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(PATH + ".tmp", "w", encoding="utf-8") as f:
            json.dump(now, f)
        os.replace(PATH + ".tmp", PATH)
        return now
