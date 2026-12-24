"""Install, use and remove the Mac app, without touching a real copy's data.

    python3 packaging/check_mac.py build/mac/TrafficWatch-1.8.0-mac.dmg

Everything goes into a temporary folder that stands in for the home folder.
Someone has to be logged in on the Mac, because the app opens its window.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

PORT = "8791"
HOME = Path(tempfile.mkdtemp(prefix="tw-check-")).resolve()
APP = HOME / "Applications" / "Traffic Watch.app"
DATA = HOME / "Library" / "Application Support" / "TrafficWatch"
ENV = {"HOME": str(HOME), "TRAFFICWATCH_PORT": PORT, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}


def check(what: str, ok: object) -> None:
    print(("ok     " if ok else "FAILED ") + what, flush=True)
    if not ok:
        log = DATA / "logs" / "trafficwatch.log"
        print(log.read_text(encoding="utf-8", errors="replace")[-6000:] if log.is_file() else "(no log)")
        subprocess.run(["pkill", "-f", str(APP)])
        raise SystemExit(1)


def ping() -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/boot-ping", timeout=3) as r:
            return json.load(r)
    except (OSError, ValueError):
        return None


def ours() -> list[str]:
    done = subprocess.run(["pgrep", "-fl", str(APP)], capture_output=True, text=True)
    return done.stdout.splitlines()


def signature_ok() -> bool:
    return subprocess.run(["codesign", "--verify", "--deep", "--strict", str(APP)]).returncode == 0


def windows() -> str:
    """How many windows macOS shows for the app. Reading what is in them would need a permission."""
    script = (
        "import Quartz\n"
        "every = Quartz.CGWindowListCopyWindowInfo(Quartz.kCGWindowListOptionOnScreenOnly, 0)\n"
        "print(sum(w['kCGWindowOwnerName'] in ('Traffic Watch', 'TrafficWatch') and w['kCGWindowLayer'] == 0 for w in every))")
    done = subprocess.run([str(APP / "Contents/Resources/python/bin/python3"), "-c", script],
                          capture_output=True, text=True)
    print(done.stderr, end="")
    return done.stdout.strip()


def install(image: Path) -> None:
    shutil.rmtree(APP, ignore_errors=True)
    place = HOME / "disk"
    place.mkdir(exist_ok=True)
    subprocess.run(["hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint", str(place), str(image)], check=True)
    try:
        APP.parent.mkdir(exist_ok=True)
        subprocess.run(["ditto", str(place / APP.name), str(APP)], check=True)
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", str(place)], check=True)


def open_app() -> None:
    values = [part for name, value in ENV.items() for part in ("--env", f"{name}={value}")]
    subprocess.run(["open", "-n", *values, str(APP)], check=True)
    for _ in range(60):
        if ping():
            break
        time.sleep(1)
    check("it opens", ping())
    time.sleep(8)
    log = (DATA / "logs" / "trafficwatch.log").read_text(encoding="utf-8", errors="replace")
    check("no error about the window", "desktop window failed" not in log.lower())
    check("its window is on the screen", windows() == "1")


def remove(*extra: str) -> None:
    inside = APP / "Contents" / "Resources"
    done = subprocess.run([str(inside / "python/bin/python3"), str(inside / "app/uninstall_unix.py"), "--yes", *extra],
                          env=ENV, capture_output=True, text=True, timeout=120)
    print(done.stdout + done.stderr, end="")
    check("removal finished", done.returncode == 0)
    check("removal takes the app away and stops it", not APP.exists() and not ping() and not ours())
    check("removal clears the AI app files", not (HOME / ".trafficwatch").exists())


def main() -> None:
    image = Path(sys.argv[1]).resolve()
    print(f"disk image: {image.stat().st_size / 1e6:.1f} MB")
    try:
        install(image)
        check("the signature is intact", signature_ok())
        open_app()
        check("the history is in the user's data folder", (DATA / "history.sqlite").is_file())
        script = (HOME / ".trafficwatch" / "script.txt").read_text(encoding="utf-8").strip()
        python = (HOME / ".trafficwatch" / "python.txt").read_text(encoding="utf-8").strip()
        check("AI apps are pointed at this copy", script.startswith(str(APP)) and python.startswith(str(APP)))
        asked = subprocess.run([python, script, "status", "--name", "Installer check"], env=ENV,
                               capture_output=True, text=True, timeout=60)
        print(asked.stdout + asked.stderr)
        check("an AI app gets an answer", "Traceback" not in asked.stderr and (asked.stdout + asked.stderr).strip())
        check("running it changes nothing inside the app", signature_ok())
        remove()
        check("removal keeps the history unless asked", (DATA / "history.sqlite").is_file())
        install(image)
        open_app()
        remove("--delete-data")
        check("removal deletes the history when asked", not DATA.exists())
        print("Everything passed.")
    finally:
        shutil.rmtree(HOME, ignore_errors=True)


if __name__ == "__main__":
    main()
