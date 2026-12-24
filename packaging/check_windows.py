"""Install, use, update and remove Traffic Watch on a throwaway Windows computer.

    python packaging/check_windows.py build/windows/TrafficWatch-1.8.0-setup.exe

Only for a computer that can be thrown away, such as a GitHub machine: it
installs for real, adds a firewall rule, and deletes the user's history.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request
import winreg
from pathlib import Path

LOCAL = Path(os.environ["LOCALAPPDATA"])
APP = LOCAL / "Programs" / "TrafficWatch"
DATA = LOCAL / "TrafficWatch"
AI_FILES = Path.home() / ".trafficwatch"
START_MENU = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Traffic Watch.lnk"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
RULE = "TrafficWatch-block-out-203.0.113.9"

# What a computer without Python has.
CLEAN = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
CLEAN["PATH"] = r"C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0"


def check(what: str, ok: object) -> None:
    print(("ok    " if ok else "FAILED ") + what, flush=True)
    if not ok:
        for log in (DATA / "logs" / "trafficwatch.log", Path(os.environ["TEMP"]) / "TrafficWatch-uninstall.txt"):
            if log.is_file():
                print(f"--- {log.name}\n{log.read_text(encoding='utf-8', errors='replace')[-6000:]}")
        raise SystemExit(1)


def powershell(command: str) -> str:
    done = subprocess.run(["powershell", "-NoProfile", "-Command", command], capture_output=True, text=True)
    return done.stdout.strip()


def listed() -> str | None:
    """The version in Windows Settings > Apps."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as root:
        for i in range(winreg.QueryInfoKey(root)[0]):
            with winreg.OpenKey(root, winreg.EnumKey(root, i)) as key:
                try:
                    if winreg.QueryValueEx(key, "DisplayName")[0] == "Traffic Watch":
                        return winreg.QueryValueEx(key, "DisplayVersion")[0]
                except OSError:
                    pass
    return None


def install(setup: Path, tasks: str) -> None:
    done = subprocess.run([str(setup), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/TASKS={tasks}"],
                          env=CLEAN, timeout=600)
    check("setup finished", done.returncode == 0)


def uninstall(*extra: str) -> int:
    """Inno Setup moves its uninstaller to a temporary file, so wait for the result, not the process."""
    code = subprocess.run([str(APP / "unins000.exe"), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", *extra],
                          env=CLEAN, timeout=300).returncode
    for _ in range(60):
        if not (APP / "unins000.exe").exists():
            break
        time.sleep(1)
    time.sleep(2)
    return code


def ping() -> dict | None:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8767/api/boot-ping", timeout=3) as r:
            return json.load(r)
    except (OSError, ValueError):
        return None


def ours() -> list[dict]:
    text = powershell(
        "@(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ($_.ExecutablePath -like '*\\Programs\\TrafficWatch\\*' -or "
        "$_.CommandLine -like '*AppData\\Local\\TrafficWatch\\webview*') } | "
        "Select-Object Name, ProcessId, ExecutablePath) | ConvertTo-Json -Compress")
    found = json.loads(text or "[]")
    return found if isinstance(found, list) else [found]


def open_app() -> None:
    subprocess.Popen(["cmd", "/c", "start", "", str(START_MENU)], env=CLEAN)
    for _ in range(90):
        if ping():
            break
        time.sleep(1)
    check("it opens from the Start menu", ping())
    for _ in range(60):
        if any(p["Name"] == "msedgewebview2.exe" for p in ours()):
            break
        time.sleep(1)
    names = [p["Name"] for p in ours()]
    check(f"its window is up ({', '.join(sorted(set(names)))})", "msedgewebview2.exe" in names)


def missing_libraries() -> list[str]:
    """Libraries that a program file needs, and that neither Windows nor the installer brings."""
    script = (
        "import sys,pathlib,pefile\n"
        "root=pathlib.Path(sys.argv[1]); have={p.name.lower() for p in root.rglob('*.dll')}\n"
        "out=set()\n"
        "for p in [*root.rglob('*.pyd'),*root.rglob('*.dll')]:\n"
        "    pe=pefile.PE(str(p),fast_load=True); pe.parse_data_directories([1])\n"
        "    for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):\n"
        "        n=e.dll.decode().lower()\n"
        "        if n.startswith(('msvcp','vcruntime','concrt','mfc')) and n not in have: out.add(f'{p.name} needs {n}')\n"
        "print('\\n'.join(sorted(out)))\n")
    done = subprocess.run([sys.executable, "-c", script, str(APP)], capture_output=True, text=True, check=True)
    return done.stdout.split("\n") if done.stdout.strip() else []


def main() -> None:
    setup = Path(sys.argv[1]).resolve()
    if os.environ.get("GITHUB_ACTIONS") != "true" and "--throwaway-computer" not in sys.argv:
        raise SystemExit("This removes Traffic Watch and its history. Add --throwaway-computer if that is fine.")
    print(f"setup file: {setup.stat().st_size / 1e6:.1f} MB")

    install(setup, "")
    version = listed()
    check(f"Windows Settings lists version {version}", version and version in setup.name)
    check("the Start menu entry is there", START_MENU.is_file())
    check("the map download is off when not chosen", (DATA / "geo.skip").is_file())
    gaps = missing_libraries()
    check(f"every library is included {gaps}", not gaps)

    open_app()
    check("it runs with its own Python", all("TrafficWatch" in p["ExecutablePath"] for p in ours() if "python" in p["Name"]))
    check("the history is in the user's data folder", (DATA / "history.sqlite").is_file())
    check("nothing is written next to the program", not (APP / "data").exists())
    script = (AI_FILES / "script.txt").read_text(encoding="utf-8").strip()
    check("AI apps are pointed at this copy", Path(script) == APP / "app" / "tw_ai.py")
    asked = subprocess.run([str(APP / "python" / "python.exe"), script, "status", "--name", "Installer check"],
                           env=CLEAN, capture_output=True, text=True, timeout=60)
    print(asked.stdout + asked.stderr)
    check("an AI app gets an answer", "Traceback" not in asked.stderr and (asked.stdout + asked.stderr).strip())

    before = ping()["instance_id"]
    install(setup, "desktop")
    check("an update stops the running copy", not ping())
    check("an update keeps the history", (DATA / "history.sqlite").is_file())
    open_app()
    check("the updated copy is a new start", ping()["instance_id"] != before)

    powershell(f"New-NetFirewallRule -DisplayName '{RULE}' -Direction Outbound -Action Block -RemoteAddress 203.0.113.9")
    powershell("Register-ScheduledTask -TaskName 'TrafficWatch-unblock-check' "
               "-Action (New-ScheduledTaskAction -Execute cmd.exe) "
               "-Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(1))")
    leftovers = ("@(Get-NetFirewallRule -DisplayName 'TrafficWatch-block-*' -ErrorAction SilentlyContinue).Count + "
                 "@(Get-ScheduledTask -TaskName 'TrafficWatch-unblock-*' -ErrorAction SilentlyContinue).Count")
    check("a test block and its timer exist", powershell(leftovers) == "2")

    uninstall()
    check("removal takes the program away", not APP.exists())
    check("removal stops it", not ping() and not ours())
    check("removal clears the block and its timer", powershell(leftovers) == "0")
    check("removal clears the Start menu, desktop and Settings entries",
          not START_MENU.exists() and not listed() and powershell(
              "Test-Path (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Traffic Watch.lnk')") == "False")
    check("removal clears the AI app files", not AI_FILES.exists())
    check("removal keeps the history unless asked", (DATA / "history.sqlite").is_file())

    install(setup, "map")
    check("choosing the map data allows its download", not (DATA / "geo.skip").exists())
    open_app()
    for _ in range(240):
        if (DATA / "dbip-city-lite.mmdb").is_file():
            break
        time.sleep(1)
    check("the map data arrives while the window is open", (DATA / "dbip-city-lite.mmdb").is_file())
    uninstall("/DELETEDATA=1")
    check("removal deletes the history when asked", not DATA.exists())
    check("nothing is left", not APP.exists() and not AI_FILES.exists() and not ours() and not listed())
    print("Everything passed.")


if __name__ == "__main__":
    main()
