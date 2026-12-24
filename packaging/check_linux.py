"""Install, use, update and remove the Linux package on a throwaway computer.

    xvfb-run dbus-run-session python3 packaging/check_linux.py build/linux/traffic-watch_1.8.0_amd64.deb

Only for a computer that can be thrown away, such as a GitHub machine. Needs
sudo without a password, and lets this user run apt without a question.
"""
from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HOME = Path.home()
DATA = Path(os.environ.get("XDG_DATA_HOME") or HOME / ".local/share") / "trafficwatch"
PROGRAM = Path("/usr/lib/traffic-watch")
RULE = """polkit.addRule(function(action, subject) {
  if (action.id == "org.freedesktop.policykit.exec" && subject.user == "%s") return polkit.Result.YES;
});
"""


def check(what: str, ok: object) -> None:
    print(("ok     " if ok else "FAILED ") + what, flush=True)
    if not ok:
        log = DATA / "logs" / "trafficwatch.log"
        print(log.read_text(encoding="utf-8", errors="replace")[-6000:] if log.is_file() else "(no log)")
        raise SystemExit(1)


def sudo(*cmd: str, text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", *cmd], input=text, text=True, capture_output=True)


def ping() -> dict | None:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8767/api/boot-ping", timeout=3) as r:
            return json.load(r)
    except (OSError, ValueError):
        return None


def ours() -> str:
    return subprocess.run(["pgrep", "-fa", "/usr/lib/traffic-watch/"], capture_output=True, text=True).stdout


def install(package: Path) -> None:
    done = sudo("apt-get", "install", "-y", "--reinstall", str(package))
    if done.returncode:
        print(done.stdout[-3000:], done.stderr[-3000:])
    check("the package installs", done.returncode == 0)


def open_app() -> None:
    subprocess.Popen(["traffic-watch"], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        if ping():
            break
        time.sleep(1)
    check("it opens", ping())
    for _ in range(30):
        if subprocess.run(["pgrep", "-f", "WebKitWebProcess"], capture_output=True).returncode == 0:
            break
        time.sleep(1)
    check("its window is up", subprocess.run(["pgrep", "-f", "WebKitWebProcess"], capture_output=True).returncode == 0)


def uninstall(*extra: str) -> None:
    done = subprocess.run(["traffic-watch", "uninstall", "--yes", *extra], capture_output=True, text=True, timeout=300)
    if done.returncode:
        print(done.stdout[-3000:], done.stderr[-3000:])
    check("removal finished", done.returncode == 0)
    check("removal takes the program away and stops it",
          not PROGRAM.exists() and not shutil.which("traffic-watch") and not ping() and not ours())
    check("removal clears the AI app files", not (HOME / ".trafficwatch").exists())


def main() -> None:
    package = Path(sys.argv[1]).resolve()
    if os.environ.get("GITHUB_ACTIONS") != "true" and "--throwaway-computer" not in sys.argv:
        raise SystemExit("This removes Traffic Watch and its history. Add --throwaway-computer if that is fine.")
    print(f"package: {package.stat().st_size / 1e6:.1f} MB")
    sudo("tee", "/etc/polkit-1/rules.d/00-traffic-watch-check.rules", text=RULE % pwd.getpwuid(os.getuid()).pw_name)

    install(package)
    open_app()
    check("the history is in the user's data folder", (DATA / "history.sqlite").is_file())
    asked = subprocess.run(["traffic-watch", "status", "--name", "Installer check"], capture_output=True, text=True, timeout=60)
    print(asked.stdout + asked.stderr)
    check("an AI app gets an answer", "Traceback" not in asked.stderr and (asked.stdout + asked.stderr).strip())

    before = ping()["instance_id"]
    install(package)
    check("an update stops the running copy", not ping())
    open_app()
    check("the updated copy is a new start, with the same history",
          ping()["instance_id"] != before and (DATA / "history.sqlite").is_file())

    sudo("nft", "add", "table", "inet", "trafficwatch")
    check("a test firewall table exists", sudo("nft", "list", "table", "inet", "trafficwatch").returncode == 0)
    uninstall()
    check("removal clears the firewall rules", sudo("nft", "list", "table", "inet", "trafficwatch").returncode != 0)
    check("removal keeps the history unless asked", (DATA / "history.sqlite").is_file())

    install(package)
    open_app()
    uninstall("--delete-data")
    check("removal deletes the history when asked", not DATA.exists())
    print("Everything passed.")


if __name__ == "__main__":
    main()
