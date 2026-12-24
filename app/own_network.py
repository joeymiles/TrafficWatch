"""Is an address on a network this PC is on right now?"""
from __future__ import annotations

import ipaddress
import time
from typing import Any

import psutil

_nets: tuple[float, list[Any]] = (0.0, [])


def current() -> list[Any]:
    """The networks this PC is on. IPv6 devices at home have public addresses."""
    global _nets
    now = time.monotonic()
    if not _nets[1] or now - _nets[0] > 60:
        found = []
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                try:
                    ip = ipaddress.ip_address(str(a.address).split("%")[0])
                    size = 64 if ip.version == 6 else (a.netmask or 32)
                    found.append(ipaddress.ip_network(f"{ip}/{size}", strict=False))
                except ValueError:
                    continue
        _nets = (now, found)
    return _nets[1]


def has(value: Any) -> bool:
    """Worked out from the address itself. What is unclear counts as at home."""
    try:
        ip = ipaddress.ip_address(str(value or "").split("%")[0])
    except ValueError:
        return True
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not ip.is_global or any(ip.version == n.version and ip in n for n in current())
