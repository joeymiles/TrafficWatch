"""Optional: what Sysmon noted about programs that closed before TrafficWatch could look.

Sysmon is Microsoft's free system logger. When the user has it, turns this on
in Settings and starts the live helper, the helper passes on two kinds of new
log entries: a program started, and a program connected. Never command lines.

It only fills in names that are missing. It adds no alerts of its own.
"""
from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from typing import Any

KEEP_SEC = 3600.0
MAX_KEPT = 4000

_lock = threading.RLock()
_started: OrderedDict[int, tuple[float, str, str]] = OrderedDict()  # pid -> (when, program, parent)
_talked: OrderedDict[tuple[str, int, int], tuple[float, str]] = OrderedDict()  # connection -> (when, program)


def _file(path: Any) -> str:
    return re.split(r"[\\/]", str(path or ""))[-1][:260]


def _put(store: OrderedDict, key: Any, value: Any) -> None:
    store.pop(key, None)
    store[key] = value
    while len(store) > MAX_KEPT:
        store.popitem(last=False)


def note(entry: dict[str, Any]) -> None:
    """One entry from the helper."""
    now, exe = time.time(), str(entry.get("exe") or "")[:1000]
    if not exe:
        return
    try:
        with _lock:
            if entry.get("t") == "started":
                _put(_started, int(entry["pid"]), (now, exe, str(entry.get("parent") or "")[:1000]))
            elif entry.get("t") == "talked":
                key = (str(entry["remote_ip"]), int(entry["remote_port"]), int(entry["local_port"]))
                _put(_talked, key, (now, exe))
    except (KeyError, TypeError, ValueError):
        pass


def parent_of(pid: int, name: str) -> str | None:
    """The file name of the program that started this one, when that program has closed."""
    with _lock:
        hit = _started.get(pid)
    # Windows reuses process numbers, so the program itself has to be the same.
    if hit is None or _file(hit[1]).lower() != name.lower():
        return None
    return _file(hit[2]) or None


def name_closed(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Name the program behind a connection that outlived it."""
    now = time.time()
    with _lock:
        if not _talked:
            return rows
        for r in rows:
            if r.get("exe") or r.get("process") not in (None, "", "?"):
                continue
            hit = _talked.get((str(r.get("remote_ip")), r.get("remote_port"), r.get("local_port")))
            if hit and now - hit[0] < KEEP_SEC:
                r["exe"], r["process"] = hit[1], _file(hit[1])
    return rows


def use(on: bool) -> None:
    """Turned on or off in Settings. Without the live helper it waits until that starts."""
    import helper_ipc

    helper_ipc.send_op("sysmon_start" if on else "sysmon_stop")
    if not on:
        with _lock:
            _started.clear()
            _talked.clear()
