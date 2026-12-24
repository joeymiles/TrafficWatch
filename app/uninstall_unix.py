"""Removes an installed copy of Traffic Watch from macOS or Linux. Asks first.

The Mac app removes itself. On Linux the package manager removes the program,
and its own script (packaging/linux/prerm) takes the firewall rules away, so
one password is enough. --yes and --delete-data are for tests.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time

import psutil

import ai_home
import paths
import unix_firewall

PACKAGE = "traffic-watch"
BUNDLE_ID = "io.github.joeymiles.trafficwatch"
CANCEL, KEEP, DELETE = "Cancel", "Keep history", "Delete everything"
QUESTION = (
    "Remove Traffic Watch from this computer?\n\n"
    "This also ends its blocks. You can keep your history and settings, in case you install it again, "
    "or delete them for good."
)


def bundle() -> str:
    """The .app folder this copy runs from: Traffic Watch.app/Contents/Resources."""
    path = os.path.dirname(os.path.dirname(paths.ROOT))
    if not path.endswith(".app"):
        raise SystemExit("This copy of Traffic Watch did not come from the Mac app.")
    return path


def _dialog(text: str, buttons: list[str]) -> str:
    """The button that was pressed. The last one is the default; closing the window is Cancel."""
    if sys.platform == "darwin":
        script = (
            'on run argv\n'
            'set names to items 2 thru -1 of argv\n'
            'return button returned of (display dialog (item 1 of argv) with title "Traffic Watch" '
            'buttons names default button (count of names) with icon caution)\n'
            'end run'
        )
        done = subprocess.run(["/usr/bin/osascript", "-e", script, text, *buttons], capture_output=True, text=True)
        return done.stdout.strip() or CANCEL
    import gi

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk

    box = Gtk.MessageDialog(message_type=Gtk.MessageType.QUESTION, text="Traffic Watch", secondary_text=text)
    for number, name in enumerate(buttons):
        box.add_button(name, number)
    box.set_default_response(len(buttons) - 1)
    answer = box.run()
    box.destroy()
    while Gtk.events_pending():
        Gtk.main_iteration()
    return buttons[answer] if 0 <= answer < len(buttons) else CANCEL


def stop_app() -> None:
    """Every program that runs from this copy, except this one."""
    me = os.getpid()
    found = []
    for proc in psutil.process_iter(["pid", "exe", "cmdline", "uids"]):
        info = proc.info
        if info["pid"] == me or not info["uids"] or info["uids"].real != os.getuid():
            continue
        where = [info["exe"] or "", *(info["cmdline"] or [])[:4]]
        root = bundle() if sys.platform == "darwin" else paths.ROOT
        if any(part.startswith(root + os.sep) for part in where):
            found.append(proc)
            try:
                proc.terminate()
            except psutil.Error:
                pass
    for proc in psutil.wait_procs(found, timeout=5)[1]:
        try:
            proc.kill()
        except psutil.Error:
            pass


def remove_program() -> bool:
    """False when the user said no to the system's password window."""
    if sys.platform == "darwin":
        if not unix_firewall.clear_all():
            return False
        stop_app()
        shutil.rmtree(bundle())
        return True
    tool = ["/usr/bin/apt-get", "remove", "-y", PACKAGE]
    if os.geteuid():
        tool.insert(0, "/usr/bin/pkexec")
    stop_app()
    return subprocess.run(tool, stdin=subprocess.DEVNULL).returncode == 0


def remove_files(delete_data: bool) -> None:
    try:
        with open(os.path.join(ai_home.HOME, "script.txt"), encoding="utf-8") as f:
            ours = f.read().strip() == ai_home.SCRIPT
    except OSError:
        ours = False
    if ours:  # another copy may have written them
        shutil.rmtree(ai_home.HOME, ignore_errors=True)
    if not delete_data:
        return
    shutil.rmtree(paths.DATA_DIR, ignore_errors=True)
    if sys.platform == "darwin":
        library = os.path.join(os.path.expanduser("~"), "Library")
        for folder in ("Caches", "WebKit", "HTTPStorages"):
            shutil.rmtree(os.path.join(library, folder, BUNDLE_ID), ignore_errors=True)
        shutil.rmtree(os.path.join(library, "Saved Application State", BUNDLE_ID + ".savedState"), ignore_errors=True)
        try:
            os.remove(os.path.join(library, "Preferences", BUNDLE_ID + ".plist"))
        except OSError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description="Remove Traffic Watch.")
    ap.add_argument("--yes", action="store_true", help="do not ask")
    ap.add_argument("--delete-data", action="store_true", help="with --yes, also delete the history")
    args = ap.parse_args()
    if not paths.INSTALLED:
        raise SystemExit("This copy was not installed. Quit it and delete its folder.")
    if args.yes:
        delete = args.delete_data
    else:
        answer = _dialog(QUESTION, [CANCEL, DELETE, KEEP])
        if answer not in (DELETE, KEEP):
            return 0
        delete = answer == DELETE
    time.sleep(0.5)  # let the window that started this finish its request
    try:
        removed = remove_program()
    except OSError as exc:
        print(f"Traffic Watch could not be removed: {exc}", file=sys.stderr)
        removed = False
    if not removed:
        if not args.yes:
            _dialog("Traffic Watch was not removed, because the system did not get permission.", ["OK"])
        return 1
    remove_files(delete)
    if not args.yes:
        _dialog("Traffic Watch was removed.", ["OK"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
