"""One cheap look at every running process per snapshot.

On Windows, asking psutil about a protected process one at a time makes it
re-read the whole process list each time. One Toolhelp snapshot gives every
name and parent in a few milliseconds. Paths are kept while the same PID still
has the same name and parent, and are read again every PATH_TTL_SEC.
"""
from __future__ import annotations

import sys
import threading
import time

import psutil

PATH_TTL_SEC = 60.0

_lock = threading.RLock()
_table: dict[int, tuple[int, str]] = {}  # pid -> (parent pid, name)
_paths: dict[int, tuple[tuple[int, str], float, str | None]] = {}


def _toolhelp() -> dict[int, tuple[int, str]]:
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    for fn in (k32.Process32FirstW, k32.Process32NextW):
        fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        fn.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return {}
    out: dict[int, tuple[int, str]] = {}
    try:
        entry = Entry()
        entry.dwSize = ctypes.sizeof(Entry)
        more = k32.Process32FirstW(snap, ctypes.byref(entry))
        while more:
            pid = int(entry.th32ProcessID)
            name = "System Idle Process" if pid == 0 else entry.szExeFile
            out[pid] = (int(entry.th32ParentProcessID), name)
            more = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return out


def refresh() -> None:
    """Take a new look. Call once at the start of each snapshot."""
    global _table
    table: dict[int, tuple[int, str]] = {}
    if sys.platform == "win32":
        try:
            table = _toolhelp()
        except Exception:
            table = {}
    with _lock:
        _table = table
        for pid in [p for p, (ident, _, _) in _paths.items() if ident != _identity(p)]:
            del _paths[pid]


def _identity(pid: int) -> tuple[int, str]:
    """What must stay the same for a cached path to be trusted."""
    row = _table.get(pid)
    if row:
        return row
    try:
        return int(psutil.Process(pid).create_time() * 1000), ""
    except (psutil.Error, OSError, ValueError, OverflowError):
        return -1, ""


def name(pid: int | None) -> str | None:
    if not pid or pid < 0:
        return None
    row = _table.get(pid)
    if row:
        return row[1]
    try:
        return psutil.Process(pid).name()
    except (psutil.Error, OSError, ValueError, OverflowError):
        return None


def parent_name(pid: int | None) -> str | None:
    if not pid or pid < 0:
        return None
    row = _table.get(pid)
    if row:
        parent = _table.get(row[0])  # a parent that has exited has no name to find
        return parent[1] if parent and row[0] else None
    try:
        return name(psutil.Process(pid).ppid())
    except (psutil.Error, OSError, ValueError, OverflowError):
        return None


def exe(pid: int | None) -> str | None:
    if not pid or pid < 0:
        return None
    now = time.monotonic()
    with _lock:
        ident = _identity(pid)
        hit = _paths.get(pid)
        if hit and hit[0] == ident and now - hit[1] < PATH_TTL_SEC:
            return hit[2]
        try:
            path = psutil.Process(pid).exe() or None
        except (psutil.Error, OSError, ValueError, OverflowError):
            path = None
        _paths[pid] = (ident, now, path)
        return path
