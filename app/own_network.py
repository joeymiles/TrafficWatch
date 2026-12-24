"""Is an address on a network this PC is on?"""
from __future__ import annotations

import ipaddress
import time
from typing import Any

import psutil

MAX_SEEN = 500
_seen: dict[Any, None] = {}  # every network since the start, so a change of network hides nothing less
_checked = 0.0


def current() -> list[Any]:
    """The networks this PC is or was on. IPv6 devices at home have public addresses."""
    global _checked
    now = time.monotonic()
    if not _seen or now - _checked > 1:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                try:
                    ip = ipaddress.ip_address(str(a.address).split("%")[0])
                    size = 64 if ip.version == 6 else (a.netmask or 32)
                    net = ipaddress.ip_network(f"{ip}/{size}", strict=False)
                    _seen.pop(net, None)  # to the end, so the oldest one is dropped first
                    _seen[net] = None
                except ValueError:
                    continue
        while len(_seen) > MAX_SEEN:
            del _seen[next(iter(_seen))]
        _checked = now
    return list(_seen)


def has(value: Any) -> bool:
    """Worked out from the address itself. What is unclear counts as at home."""
    try:
        ip = ipaddress.ip_address(str(value or "").split("%")[0])
    except ValueError:
        return True
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not ip.is_global or any(ip.version == n.version and ip in n for n in current())
