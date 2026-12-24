"""Live address lookups on Linux, from systemd's own monitor.

Linux asks for the user's password first, because lookups show what everyone on
this computer visits. Only "resolvectl monitor" runs as administrator. It ends
at the first lookup after this app is gone. It does not say which program asked.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from collections import deque
from typing import Any

import unix_firewall
import unix_sockets

TOOL = "/usr/bin/resolvectl"
_lock = threading.RLock()
_events: deque[dict[str, Any]] = deque(maxlen=500)
_child: subprocess.Popen | None = None
_count = 0
_error: str | None = None


def unavailable() -> str:
    """Why lookups cannot be read here, in words for the user. Empty when they can."""
    if unix_sockets.MAC:
        return "macOS does not let apps see address lookups."
    if not os.path.isfile(TOOL) or not _asked_first():
        return "Address lookups can only be read where systemd-resolved does them."
    if os.geteuid() and not (os.path.isfile("/usr/bin/pkexec") and (
            os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))):
        return "Address lookups can only be read from a desktop session, where Linux can ask for your password."
    return ""


def _asked_first() -> bool:
    """Do programs here look addresses up through systemd-resolved?"""
    for path, sign in (("/etc/resolv.conf", r"^\s*nameserver\s+127\.0\.0\.5[34]\b"), ("/etc/nsswitch.conf", r"^hosts:.*\bresolve\b")):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                if re.search(sign, f.read(), re.M):
                    return os.path.exists("/run/systemd/resolve")
        except OSError:
            continue
    return False


def parse(line: str) -> dict[str, Any] | None:
    """One answer, in the shape that dns_log.py takes."""
    try:
        data = json.loads(line)
        asked = next(q for q in data["question"] if int(q["type"]) in (1, 28))  # A and AAAA
        found = []
        for item in data.get("answer") or []:
            address = (item.get("rr") or {}).get("address")
            if address:
                found.append(str(ipaddress.ip_address(bytes(address))))
        return {
            "name": str(asked["name"])[:253], "results": found, "ts": time.time(), "source": "helper",
            "nxdomain": data.get("state") == "rcode-failure" and data.get("rcode") == 3,
        }
    except (ValueError, KeyError, StopIteration, TypeError, AttributeError):
        return None


def _read(child: subprocess.Popen) -> None:
    global _child, _count, _error
    for line in child.stdout or ():
        event = parse(line)
        if event:
            with _lock:
                _events.append(event)
                _count += 1
    child.wait()
    with _lock:
        if _child is child:
            _child = None
            _error = "The lookup monitor stopped."


def start() -> dict[str, Any]:
    global _child, _error
    why = unavailable()
    if why:
        return {"ok": False, "error": why}
    with _lock:
        if _child is not None:
            return {"ok": True, "already": True, "connected": True}
    cmd = [TOOL, "monitor", "--json=short"]
    if os.geteuid():
        cmd.insert(0, "/usr/bin/pkexec")
    env = {k: os.environ[k] for k in unix_firewall.SESSION_KEYS if k in os.environ}
    env.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    try:
        child = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            errors="replace", env=env,
        )
    except OSError as exc:
        return {"ok": False, "error": str(exc)[:160]}
    deadline = time.monotonic() + unix_firewall.ANSWER_SEC
    while time.monotonic() < deadline:
        code = child.poll()
        if code == 126:
            return {"ok": False, "cancelled": True, "error": "You said no to the Linux permission request."}
        if code is not None:
            return {"ok": False, "error": f"The lookup monitor did not start (code {code})."}
        if _running(child.pid):
            with _lock:
                _child, _error = child, None
            threading.Thread(target=_read, args=(child,), name="tw-linux-dns", daemon=True).start()
            return {"ok": True, "launched": True, "connected": True}
        time.sleep(0.3)
    child.kill()
    return {"ok": False, "error": "Linux did not get an answer in time."}


def _running(pid: int) -> bool:
    """pkexec turns into the monitor itself once the user has said yes."""
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as f:
            return f.read().strip() == "resolvectl"
    except OSError:
        return False


def drain() -> list[dict[str, Any]]:
    with _lock:
        out = list(_events)
        _events.clear()
    return out


def status() -> dict[str, Any]:
    with _lock:
        on = _child is not None
        return {"connected": on, "dns": on, "limited": not on, "dns_events_count": _count, "last_error": _error}
