"""One cheap look at every running process per snapshot.

On Windows, asking psutil about a protected process one at a time makes it
re-read the whole process list each time. One Toolhelp snapshot gives every
name and parent in a few milliseconds. Paths are kept while the same PID still
has the same name, parent and start time, and are read again every PATH_TTL_SEC.
"""
from __future__ import annotations

import os
import sys
import threading
import time

import psutil

import paths
import sysmon

PATH_TTL_SEC = 60.0

_lock = threading.RLock()
_table: dict[int, tuple[int, str]] = {}  # pid -> (parent pid, name)
_paths: dict[int, tuple[tuple, float, str | None]] = {}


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
        for pid in [p for p in _paths if table and p not in table]:
            del _paths[pid]


def _created(pid: int) -> int | None:
    """Start time from one light call, so a reused PID never keeps the old path.

    None when Windows refuses even that, which it does only for its own core programs.
    """
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        t = [wintypes.FILETIME() for _ in range(4)]
        if not k32.GetProcessTimes(handle, *(ctypes.byref(x) for x in t)):
            return None
        return (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime
    finally:
        k32.CloseHandle(handle)


def _identity(pid: int) -> tuple:
    """What must stay the same for a cached path to be trusted."""
    row = _table.get(pid)
    if row:
        return (*row, _created(pid))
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
        parent = _table.get(row[0]) if row[0] else None
        # A parent that has exited has no name here, but Sysmon may have noted it.
        return parent[1] if parent else sysmon.parent_of(pid, row[1])
    try:
        return name(psutil.Process(pid).ppid())
    except (psutil.Error, OSError, ValueError, OverflowError):
        return None


def replaced(pid: int | None) -> bool:
    """Linux: the file at the program's path is not the one that is running.

    An update does this, and so does a program that hides behind another one's path.
    """
    if not pid or not sys.platform.startswith("linux"):
        return False
    path = exe(pid)
    if not path:
        return False
    try:
        running = os.stat(f"/proc/{pid}/exe")
    except OSError:
        return False
    try:
        there = os.stat(path)
    except OSError:
        return True
    return (running.st_dev, running.st_ino) != (there.st_dev, there.st_ino)


def anyone_can_write(path: str) -> bool:
    """Is a folder on the way to this file open to someone other than the administrator?"""
    folder = os.path.dirname(path)
    while True:
        try:
            st = os.stat(folder)
            if st.st_uid != 0 or st.st_mode & 0o002 or (st.st_mode & 0o020 and st.st_gid != 0):
                return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
        if folder in ("/", ""):
            return False
        folder = os.path.dirname(folder)


def exe(pid: int | None) -> str | None:
    if not pid or pid < 0:
        return None
    now = time.monotonic()
    with _lock:
        ident = _identity(pid)
        hit = _paths.get(pid)
        known = len(ident) < 3 or ident[2] is not None
        if hit and known and hit[0] == ident and now - hit[1] < PATH_TTL_SEC:
            return hit[2]
        try:
            path = psutil.Process(pid).exe() or None
        except (psutil.Error, OSError, ValueError, OverflowError):
            path = None
        _paths[pid] = (ident, now, path)
        return path
