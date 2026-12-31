---
name: verify
description: "Check a TrafficWatch change by running the real, built app and trying to break it. Use before calling any change to what the app does finished, but not for docs or tests alone."
user-invocable: true
---

Never test with a real threat-list key, a real password or someone's own history.

## 1. Build it the way it ships, and start what you built

Tests first, from the repository's root, in a virtual environment:

```
python -m pip install -r app/requirements.txt pytest
python -m pytest -q
node --check app/static/js/app.js && node --check app/static/js/boot.js && node --check app/static/js/simple.js
```

Then build the installer on each system it ships on, and run its check. The check installs the app, opens it, and removes it again. The Windows and Linux checks also update it.

| | Build | Check |
|---|---|---|
| Windows (Python 3.14, Inno Setup 6) | `python packaging/build_windows.py` | `python -m pip install pefile==2024.8.26`, then `python packaging/check_windows.py (Get-Item build/windows/*-setup.exe)` |
| Mac (Apple silicon, Xcode command line tools) | `python3 packaging/build_mac.py` | `python3 packaging/check_mac.py build/mac/*-mac.dmg` |
| Linux (Ubuntu or Debian, with `xvfb`, `dbus`, `nftables` and `sudo` without a password) | `python3 packaging/build_linux.py` | `xvfb-run -a dbus-run-session python3 packaging/check_linux.py build/linux/*.deb` |

- **The Windows and Linux checks delete Traffic Watch and its history from the computer they run on.** They refuse to run outside GitHub Actions without `--throwaway-computer`. Add that only on a computer that can be thrown away, never on one where someone uses the app.
- The Mac check uses a temporary folder in place of the home folder. Someone has to be logged in on the Mac.
- On Linux, `/usr/bin/python3` has to be the system's own version. With another one the window cannot load GTK.
- A system you don't have: the **Installers** workflow builds and checks all three. It runs on pull requests that touch `app/`, `packaging/` or `plugin/`, and can be started by hand.

To try something quickly between builds, start the source on a spare port. This does not replace the build.

| | Window | Server only |
|---|---|---|
| Windows | `.\start.ps1 -Port 8770` | `.\start.ps1 -NoBrowser -Port 8770` |
| Mac and Linux | `TRAFFICWATCH_PORT=8770 sh start.sh` | `TRAFFICWATCH_PORT=8770 sh start.sh --server` |

- The first start asks before it installs packages. Without a terminal, `start.sh` takes that as a no and stops, so first run `python3 -m venv .venv` and `.venv/bin/pip install -r app/requirements.txt`.
- Server only prints a pairing address that works once, for about 5 minutes. Open it in a browser. `/api/boot-ping` says whether the app is up.
- Each start points AI apps at the copy that started, through `.trafficwatch` in the home folder. If the computer also has an installed copy, open that one again when you are done.

## 2. Use it as a person would

Do the thing you changed, through the window, then what is beside it: the simple screen, **Advanced** with the globe and the list, an alert and its **Details**, **Settings**. An answer from the server alone is not enough. If you changed what an AI app reads or suggests, ask through `app/tw_ai.py` too, once before and once after saying yes in the window.

## 3. Try to break it

Use a workflow or helpers, where you have them, to find edge cases. Give each a different angle.

- odd, empty or huge input
- stopping halfway: closing the window, quitting, or saying no to the system's password question
- the same thing twice, a second start while it runs, and fast clicking
- a busy computer, and thousands of connections
- a small window (the smallest is 900 by 600)
- no internet, and no map data
- the setting switched off: live DNS, AI access
- an update over an older version, with its history
- each system it ships on

Test blocking only with an address that is reserved for documentation, such as `203.0.113.9`, and undo it.

## 4. Fix what you find

For each fault, make it fail in a test in `tests/` first. Fix the cause, then look for the same cause elsewhere, on the other systems too. Then start again from step 1: a check from before the fix does not count.

## 5. Say what you did

Say what you ran and what it showed, with numbers, on which systems. Name what you could not check. If it did not build or start, give the error. Passing tests alone do not make a change finished.
