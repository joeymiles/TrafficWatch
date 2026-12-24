"""Notices when the router on this network is suddenly a different device.

Someone on the same network can pretend to be the router, so that traffic
passes through their device first. The router's hardware address then changes
while this computer stays on the same network. Joining another network, waking
up somewhere else, or turning a VPN on also changes it, so those start over
without a word.

A new address is never accepted here. It is reported again whenever it comes
back, and alerts.py stays quiet only about one the user said they know.

It only reads what the system already knows. Nothing is sent to the network.
Sign: router_changed. Since macOS 27, a Mac tells hardware addresses only to
programs signed by Apple, so the check does not work there (see limits.py).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys
import threading
import time
from typing import Any, NamedTuple

import net_context
import unix_sockets

DATA_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
PATH = os.path.join(DATA_DIR, "router.json")
CHECK_SEC = 10.0
GAP_SEC = 90.0  # longer without a look: the computer may have slept and moved
SURE_SEC = 20.0  # a change has to last this long


class Router(NamedTuple):
    iface: int | str
    ip: str
    mac: str
    others: dict[str, str]  # hardware address -> another device's IP on this link


_lock = threading.RLock()
_last_look = 0.0
_last_found = 0.0
_link: tuple | None = None  # (iface, router IP) being watched
_since = 0.0  # when watching this link began
_net: str | None = None  # hashed name of the network, once known
_known: set[str] = set()
_others: dict[str, str] = {}
_suspect: tuple[str, float] | None = None  # (new hardware address, first seen)
_told: str | None = None  # reported, and still in place
_compared = False


def _reset() -> None:
    global _link, _since, _net, _suspect, _told, _compared
    _link, _since, _net, _suspect, _told, _compared = None, 0.0, None, None, None, False
    _known.clear()
    _others.clear()


# --- Reading what the system knows ---------------------------------------

def _mac(raw: bytes) -> str | None:
    if len(raw) != 6 or raw in (b"\0" * 6, b"\xff" * 6):
        return None
    return ":".join(f"{b:02x}" for b in raw)


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def _pick(iface: int | str, router_ip: str, table: list[tuple[int | str, str, str | None]]) -> Router | None:
    here = {ip: mac for i, ip, mac in table if i == iface and mac}
    mac = here.pop(router_ip, None)
    return Router(iface, router_ip, mac, {m: ip for ip, m in here.items()}) if mac else None


def _windows() -> Router | None:
    import ctypes

    api = ctypes.WinDLL("iphlpapi")
    route = (ctypes.c_uint32 * 14)()  # MIB_IPFORWARDROW
    # Asks which way traffic to the internet would go. This sends nothing.
    if api.GetBestRoute(ctypes.c_uint32(0x08080808), ctypes.c_uint32(0), ctypes.byref(route)):
        return None
    hop, iface = struct.pack("<I", route[3]), int(route[4])
    size = ctypes.c_ulong(0)
    api.GetIpNetTable(None, ctypes.byref(size), False)
    if not size.value:
        return None
    buf = ctypes.create_string_buffer(size.value + 24 * 32)  # room for a few that appear meanwhile
    size = ctypes.c_ulong(len(buf))
    if api.GetIpNetTable(buf, ctypes.byref(size), False):
        return None
    table: list[tuple[int | str, str, str | None]] = []
    for n in range(struct.unpack_from("<I", buf.raw, 0)[0]):
        index, length, phys, addr, kind = struct.unpack_from("<II8s4sI", buf.raw, 4 + 24 * n)
        if kind != 2:  # 2 is an entry that is no longer valid
            table.append((index, _ip(addr), _mac(phys[:length])))
    return _pick(iface, _ip(hop), table)


def _linux() -> Router | None:
    best = None
    with open("/proc/net/route", encoding="ascii") as f:
        for line in f.readlines()[1:]:
            p = line.split()
            if p[1] == "00000000" and int(p[3], 16) & 2 and (best is None or int(p[6]) < best[2]):
                best = (p[0], _ip(struct.pack("<I", int(p[2], 16))), int(p[6]))
    if best is None:
        return None
    with open("/proc/net/arp", encoding="ascii") as f:
        rows = [line.split() for line in f.readlines()[1:]]
    # flags 0x2: the entry is complete
    return _pick(best[0], best[1], [
        (r[5], r[0], _mac(bytes.fromhex(r[3].replace(":", "")))) for r in rows if int(r[2], 16) & 2
    ])


def parse_arp(text: str) -> list[tuple[int | str, str, str | None]]:
    """Lines like "? (192.168.1.1) at a4:5e:60:1:2:3 on en0 ifscope [ethernet]"."""
    return [
        (link, ip, _mac(bytes(int(x, 16) for x in mac.split(":"))))
        for ip, mac, link in re.findall(r"\(([\d.]+)\) at ((?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}) on (\S+)", text)
    ]


def _macos() -> Router | None:
    route = unix_sockets.run(["/sbin/route", "-n", "get", "default"]) or ""
    router = re.search(r"gateway: ([\d.]+)$", route, re.M)
    link = re.search(r"interface: (\S+)", route)
    if not router or not link:
        return None
    return _pick(link[1], router[1], parse_arp(unix_sockets.run(["/usr/sbin/arp", "-an"]) or ""))


def look() -> Router | None:
    try:
        if sys.platform == "win32":
            return _windows()
        if sys.platform.startswith("linux"):
            return _linux()
        if sys.platform == "darwin":
            return _macos()
    except (OSError, ValueError, IndexError, struct.error):
        pass
    return None


# --- Networks the user trusts --------------------------------------------

def _print_of(net: str, mac: str) -> str:
    return hashlib.sha256(f"{net}|{mac}".encode()).hexdigest()[:24]


def _saved() -> dict[str, list[str]]:
    try:
        with open(PATH, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return {str(k): [str(x) for x in v] for k, v in data.items() if isinstance(v, list)} if isinstance(data, dict) else {}


def _remember(net: str, mac: str) -> None:
    data = _saved()
    data[net] = [_print_of(net, mac)]
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(PATH + ".tmp", "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(PATH + ".tmp", PATH)
    except OSError as exc:
        print(f"  Router check: could not save: {type(exc).__name__}", flush=True)


# --- The check ------------------------------------------------------------

def _sign(net: str | None, mac: str, taken: bool, detail: str) -> dict[str, Any]:
    return {
        "id": "router_changed",
        "label": "router changed",
        # The new address already belonged to another device here: that is how a stand-in looks.
        "severity": "high" if taken else "medium",
        "detail": detail,
        # Knowing a router on one network says nothing about another network, or an unknown one.
        "digest": _print_of(net, mac) if net else None,
    }


def _end(mac: str) -> str:
    return "..." + mac[-8:]  # enough to compare with the label on a router


def check(ctx: dict[str, Any], now: float | None = None) -> dict[str, Any] | None:
    """One look. Returns a sign each time a stand-in appears."""
    global _last_look, _last_found, _link, _since, _net, _suspect, _told, _compared
    now = time.time() if now is None else now
    with _lock:
        if 0 <= now - _last_look < CHECK_SEC:
            return None
        _last_look = now
        if ctx.get("stale"):  # a link or address just changed
            _reset()
            return None
        found = look()
        if found is None:
            return None  # the system forgets an address now and then; a long silence starts over below
        gap, _last_found = now - _last_found, now
        if not 0 <= gap <= GAP_SEC or (found.iface, found.ip) != _link:
            _reset()
            _link, _since = (found.iface, found.ip), now
        # The name of the network counts only if it was read after the moment in question.
        read_at = float(ctx.get("looked_at") or 0)
        name = ctx.get("primary_hash")
        if read_at > _since:
            if _net is not None and name != _net:
                _reset()
                _link, _since = (found.iface, found.ip), now
            else:
                _net = name

        if not _known:
            _known.add(found.mac)
        if found.mac in _known:
            _told = None
            _others.clear()
            _others.update(found.others)
            if _suspect and now - _suspect[1] > 300:
                _suspect = None
            if _compared or _net is None or ctx.get("trust") != "trusted":
                return None
            _compared = True
            kept = _saved().get(_net, [])
            if not kept:
                _remember(_net, found.mac)  # the first one seen on a network the user trusts
            elif _print_of(_net, found.mac) not in kept:
                return _sign(_net, found.mac, False, f"router address now ends in {_end(found.mac)}, new on this trusted network")
            return None

        if found.mac == _told:
            return None
        if _net and ctx.get("trust") == "trusted" and _print_of(_net, found.mac) in _saved().get(_net, []):
            _known.clear()  # the remembered router is back
            _known.add(found.mac)
            _suspect = _told = None
            return None
        if _suspect is None or _suspect[0] != found.mac:
            _suspect = (found.mac, now)
            return None
        first = _suspect[1]
        if now - first < SURE_SEC or read_at <= first:
            return None  # not sure yet that this is still the same network
        before = sorted(_known)[0]
        taken = found.mac in _others
        _told, _suspect = found.mac, None
        detail = f"router address was {_end(before)}, now {_end(found.mac)}"
        if taken:
            detail += f", which was {_others[found.mac]} before"
        return _sign(_net, found.mac, taken, detail)


def attach(rows: list[dict[str, Any]], ctx: dict[str, Any]) -> list[dict[str, Any]]:
    sign = check(ctx)
    if sign:
        net_context.machine_row(rows)["signals"].append(sign)
    return rows
