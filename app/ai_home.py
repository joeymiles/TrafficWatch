"""Tells AI apps where Traffic Watch is installed.

A plugin is copied into the AI app's own folder, so it cannot know where this
copy of Traffic Watch lives. Each start writes that to ~/.trafficwatch, one
line per file so that a .cmd file can read it. Nothing secret is in there; the
keys of AI apps are next to it, written by tw_ai.py. Uninstall removes it all.
"""
from __future__ import annotations

import os
import sys

HOME = os.path.join(os.path.expanduser("~"), ".trafficwatch")
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tw_ai.py")


def python() -> str:
    """The Python that runs Traffic Watch, as the version that can talk over a pipe."""
    exe = sys.executable
    folder, name = os.path.split(exe)
    if name.lower() == "pythonw.exe":
        console = os.path.join(folder, "python.exe")
        if os.path.isfile(console):
            return console
    return exe


def write() -> None:
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    for name, text in (("python.txt", python()), ("script.txt", SCRIPT)):
        path = os.path.join(HOME, name)
        with open(path + ".tmp", "w", encoding="utf-8", newline="\n") as f:
            f.write(text + "\n")
        os.replace(path + ".tmp", path)
