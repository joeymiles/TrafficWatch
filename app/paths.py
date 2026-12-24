"""Where Traffic Watch keeps its files.

A copy run from its own folder keeps them in data/ next to app/. An installed
copy has a file named "installed" next to this one, written by the installer
build. It keeps them in the user's own data folder, so that an update can
replace the whole program without touching them.
"""
from __future__ import annotations

import os
import sys

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(APP_DIR)


def _data_dir(installed: bool) -> str:
    if not installed:
        return os.path.join(ROOT, "data")
    home = os.path.expanduser("~")
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        return os.path.join(base, "TrafficWatch")
    if sys.platform == "darwin":
        return os.path.join(home, "Library", "Application Support", "TrafficWatch")
    base = os.environ.get("XDG_DATA_HOME", "")
    return os.path.join(base if os.path.isabs(base) else os.path.join(home, ".local", "share"), "trafficwatch")


INSTALLED = os.path.isfile(os.path.join(APP_DIR, "installed"))
DATA_DIR = _data_dir(INSTALLED)

UNINSTALLER = os.path.join(ROOT, "unins000.exe")  # made by the Windows installer


def open_command() -> list[str]:
    """Opens an installed copy."""
    if os.name == "nt":
        return [os.path.join(ROOT, "python", "pythonw.exe"), os.path.join(APP_DIR, "desktop.py")]
    if sys.platform == "darwin":
        return ["/usr/bin/open", os.path.dirname(os.path.dirname(ROOT))]
    return ["/usr/bin/traffic-watch"]


def uninstall_command() -> list[str]:
    """Starts the uninstaller of an installed copy, which asks first."""
    if os.name == "nt":
        return [UNINSTALLER]
    if sys.platform == "darwin":
        return [sys.executable, os.path.join(APP_DIR, "uninstall_unix.py")]
    return ["/usr/bin/traffic-watch", "uninstall"]
