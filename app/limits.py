"""What this system does not let Traffic Watch see or do, in words for the user."""
from __future__ import annotations

import os
import time
from typing import Any

import firewall
import paths
import router_check
import unix_dns
import unix_sockets

NAME = "Windows" if unix_sockets.WINDOWS else "macOS" if unix_sockets.MAC else "Linux"
KEEP_SEC = 120
_kept: tuple[float, bool, dict[str, Any]] | None = None
_ASKS = {
    "Windows": "Windows is asking for your permission. Choose Yes to block.",
    "macOS": "macOS is asking for your password, to block this address.",
    "Linux": "Linux is asking for your password, to block this address.",
}


def _mac() -> list[str]:
    out = [
        unix_dns.unavailable() + " Names come from the addresses instead, so an alert about "
        "unusual lookups is less likely here.",
        "Wi-Fi name: macOS hides it. A network is recognized by its router instead.",
    ]
    if router_check.look() is None:
        out.append(
            "Stand-in routers: macOS does not tell Traffic Watch which device the router is, so it cannot warn "
            "when another device takes its place.")
    return out


def _linux() -> list[str]:
    out = []
    if os.geteuid():
        out.append(
            "Programs of the system and of other users: Linux only gives the name of their service, or none. "
            "Their files are not checked, and they cannot be ended here.")
    if not os.path.isdir("/var/lib/dpkg/info"):
        out.append(
            "Who made a program: this can only be checked for snaps on this kind of Linux, so an alert that "
            "depends on it stays a smaller thing.")
    why = unix_dns.unavailable()
    out.append(why or "Address lookups: they show once you turn on live DNS, but not which program asked.")
    return out


def current(admin_limited: bool = False) -> dict[str, Any]:
    """Asking takes a few commands and the answer rarely changes, so it is kept for a while."""
    global _kept
    now = time.monotonic()
    if _kept is None or _kept[1] != admin_limited or now - _kept[0] > KEEP_SEC:
        _kept = (now, admin_limited, _current(admin_limited))
    return _kept[2]


def _current(admin_limited: bool) -> dict[str, Any]:
    found = []
    if admin_limited:
        found.append("Connections: this system only shows those of your own programs.")
    if not unix_sockets.WINDOWS:
        found += _mac() if unix_sockets.MAC else _linux()
    why = firewall.unavailable()
    if why:
        found.append(why)
    elif not unix_sockets.WINDOWS:
        found.append(f"Blocking: {NAME} forgets a block when this computer restarts.")
    return {
        "name": NAME,
        "asks": _ASKS[NAME],
        "live_dns": unix_sockets.WINDOWS or not unix_dns.unavailable(),
        "limits": found,
        "uninstall": unix_sockets.WINDOWS or paths.INSTALLED,
    }
