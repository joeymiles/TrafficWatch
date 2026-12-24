"""Unelevated named-pipe client for the TrafficWatch elevated DNS+TCP helper.

The Flask/pywebview process must NEVER host ETW. This module:
  - shows a one-time consent MessageBox
  - starts helper\\tw_helper.cs via UAC (see _launch_script)
  - reads JSON lines into bounded rings (DNS + TCP)
  - degrades (never crashes) if the helper is missing

Pipe: TrafficWatch-helper. The helper lets in only this process.
Timed opens only (_open_pipe_timed / WaitNamedPipe) -- never block Flask/UAC.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import subprocess
try:
    from ps51_env import clean_ps51_env
except Exception:  # pragma: no cover
    def clean_ps51_env(base=None):
        import os as _os
        e = dict(base if base is not None else _os.environ)
        e.pop("PSModulePath", None)
        return e
import threading
import time
from collections import deque
from typing import Any

import elevate
import unix_dns
import prefs
import sysmon

ROOT = os.path.dirname(os.path.abspath(__file__))
HELPER_SRC = os.path.join(ROOT, "helper", "tw_helper.cs")
# SHA-256 of tw_helper.cs with LF line ends. Windows only compiles that exact text.
HELPER_SHA256 = "153255E63F373B9C67A796B7EBA256F23C6A6BC6B0F40807743423071F97E2E0"
PIPE_NAME = "TrafficWatch-helper"

CONSENT_TITLE = "TrafficWatch - Enable live DNS + TCP?"
CONSENT_TEXT = (
    "This starts a small helper as administrator, so TrafficWatch can see in "
    "real time which program looks up which name, whether a connection is "
    "outgoing or incoming, and how many bytes it moves.\n\n"
    "The helper listens to Windows network events (ETW). It never sees the "
    "contents of your traffic, changes no Windows settings, and talks only to "
    "TrafficWatch on this PC. It stops when TrafficWatch stops.\n\n"
    "Windows will ask for permission next.\n\n"
    "Yes = start the helper now.\n"
    "No = keep the 20-second DNS poll, without live details."
)

RING_MAX = 200
TCP_RING_MAX = 400
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_lock = threading.RLock()
_events: deque[dict[str, Any]] = deque(maxlen=RING_MAX)
_tcp_events: deque[dict[str, Any]] = deque(maxlen=TCP_RING_MAX)
# Latest flow snapshot by 4-tuple key and by pid|remote|rport
_tcp_flows: dict[str, dict[str, Any]] = {}
_state: dict[str, Any] = {
    "connected": False,
    "elevated": False,
    "dns": False,
    "log_enabled": False,
    "last_error": None,
    "dns_events_count": 0,
    "pipe": PIPE_NAME,
    "limited": True,
    "tcp": False,
    "tcp_limited": True,
    "tcp_events_count": 0,
    "tcp_error": None,
    "tcp_source": "none",
    "storm_trips": 0,
    "sysmon": False,
    "sysmon_error": None,
}
_pipe_path = ""  # a new random name for each helper start
_stop = threading.Event()
_reader_started = False
_fp = None  # binary pipe file
_write_lock = threading.Lock()


def _set_error(msg: str | None) -> None:
    with _lock:
        _state["last_error"] = msg


def status() -> dict[str, Any]:
    own = {} if os.name == "nt" else unix_dns.status()
    with _lock:
        return {
            "connected": bool(_state["connected"]),
            "elevated": bool(_state["elevated"]),
            "dns": bool(_state["dns"]),
            "log_enabled": bool(_state["log_enabled"]),
            "last_error": _state["last_error"],
            "dns_events_count": int(_state["dns_events_count"] or 0),
            "pipe": PIPE_NAME,
            "limited": (not _state["connected"]) or (not _state["dns"]),
            "tcp": bool(_state["tcp"]),
            "tcp_limited": os.name == "nt" and (bool(_state["tcp_limited"]) or not _state["tcp"]),
            "tcp_events_count": int(_state["tcp_events_count"] or 0),
            "tcp_error": _state["tcp_error"],
            "tcp_source": _state.get("tcp_source") or "none",
            "storm_trips": int(_state.get("storm_trips") or 0),
            "sysmon": bool(_state["connected"] and _state["sysmon"]),
            "sysmon_error": _state["sysmon_error"],
            **own,
        }


def drain_events() -> list[dict[str, Any]]:
    """Pop currently buffered DNS helper events (caller owns them)."""
    if os.name != "nt":
        return unix_dns.drain()
    out: list[dict[str, Any]] = []
    with _lock:
        while _events:
            out.append(_events.popleft())
    return out


def drain_tcp_events() -> list[dict[str, Any]]:
    """Pop buffered TCP helper events."""
    out: list[dict[str, Any]] = []
    with _lock:
        while _tcp_events:
            out.append(_tcp_events.popleft())
    return out


def peek_events(limit: int = 80) -> list[dict[str, Any]]:
    with _lock:
        items = list(_events)
    if limit > 0:
        items = items[-limit:]
    return items


def tcp_flow_index() -> dict[str, dict[str, Any]]:
    """Copy of latest TCP flows keyed by 4-tuple and pid|remote|port."""
    with _lock:
        return dict(_tcp_flows)


def tcp_flows_list(limit: int = 200) -> list[dict[str, Any]]:
    with _lock:
        items = list(_tcp_flows.values())
    if limit > 0 and len(items) > limit:
        items = items[-limit:]
    return items


def _flow_keys(obj: dict[str, Any]) -> list[str]:
    lip = str(obj.get("local_ip") or "")
    lport = obj.get("local_port")
    rip = str(obj.get("remote_ip") or "")
    rport = obj.get("remote_port")
    pid = obj.get("pid")
    return [
        f"{lip}|{lport}|{rip}|{rport}",
        f"|{lport}|{rip}|{rport}",
        f"{pid}|{rip}|{rport}",
        f"{pid}|{rip}|",
    ]


def _ingest_tcp(obj: dict[str, Any]) -> None:
    """Update flow index + ring. Called under _lock."""
    _tcp_events.append(obj)
    _state["tcp_events_count"] = int(_state["tcp_events_count"] or 0) + 1
    kind = str(obj.get("kind") or "")
    keys = _flow_keys(obj)
    primary = keys[0]
    prev = _tcp_flows.get(primary) or {}
    row = dict(prev)
    for k in (
        "dir",
        "pid",
        "proc",
        "local_ip",
        "local_port",
        "remote_ip",
        "remote_port",
        "bytes_out",
        "bytes_in",
        "duration_ms",
        "ts",
    ):
        if obj.get(k) is not None or k in ("bytes_out", "bytes_in"):
            if k in obj:
                row[k] = obj.get(k)
    row["kind"] = kind or row.get("kind")
    row["updated"] = time.time()
    if kind == "close":
        row["closed"] = True
    for k in keys:
        if not k or k.count("|") < 2:
            continue
        if k in ("|||", "|None|None|None", "None|None|None"):
            continue
        _tcp_flows[k] = row
    if len(_tcp_flows) > 1200:
        ordered = sorted(_tcp_flows.items(), key=lambda kv: float(kv[1].get("updated") or 0))
        for drop_k, _ in ordered[:400]:
            _tcp_flows.pop(drop_k, None)


def _current_user_sid() -> str:
    if os.name != "nt":
        return ""
    try:
        completed = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
        line = (completed.stdout or "").strip().replace('"', "")
        if "," in line:
            sid = line.split(",")[-1].strip()
            if sid.startswith("S-1-"):
                return sid
    except Exception:
        pass
    return ""


def _launch_script(parent_pid: int, sid: str, pipe: str) -> str:
    """What runs as administrator: check the helper's text, compile it, run it.

    The file is read once, and the text that was checked is the text that is
    compiled. The compiler works in a folder only administrators can write to.
    """
    if sid and not re.fullmatch(r"S-1-[0-9-]+", sid):
        raise ValueError("not a user id")
    if not re.fullmatch(r"[A-Za-z0-9-]+", pipe):
        raise ValueError("not a pipe name")
    # As base64, because PowerShell takes several characters for a closing quote.
    where = base64.b64encode(HELPER_SRC.encode("utf-8")).decode("ascii")
    return elevate.PREAMBLE + (
        f"$src = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{where}'))\n"
        f"$want = '{HELPER_SHA256}'\n"
        f"$parent = {int(parent_pid)}\n"
        f"$sid = '{sid}'\n"
        f"$pipe = '{pipe}'\n"
    ) + r"""
$text = [IO.File]::ReadAllText($src).Replace("`r", '')
$sha = [Security.Cryptography.SHA256]::Create()
$got = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-', '')
if ($got -ne $want) { exit 3 }
$work = Join-Path ([Environment]::GetFolderPath('Windows')) ('Temp\TrafficWatch-' + [Guid]::NewGuid().ToString('N'))
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
[void][IO.Directory]::CreateDirectory($work, $acl)
$env:TEMP = $work
$env:TMP = $work
$env:LIB = ''
try { Add-Type -TypeDefinition $text -Language CSharp -ReferencedAssemblies System.Core }
catch { exit 4 }
finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
exit [TrafficWatch.Helper]::Run($parent, $sid, $pipe)
"""


_LAUNCH_ERRORS = {
    3: "The helper file is not the one that came with this TrafficWatch version, so it was not started. Reinstall TrafficWatch.",
    4: "Windows could not prepare the helper.",
    5: "Windows did not give the helper administrator rights.",
    6: "Windows would not start live network events.",
    7: "Another TrafficWatch helper is still running. Close the other TrafficWatch, then try again.",
}


def _message_box_yes_no(text: str, title: str) -> str:
    """Return 'yes', 'no', or 'error'. ASCII MessageBox; never raises."""
    if os.name != "nt":
        return "error"
    try:
        import ctypes

        MB_YESNO = 0x04
        MB_ICONQUESTION = 0x20
        MB_SETFOREGROUND = 0x00010000
        MB_TOPMOST = 0x00040000
        IDYES = 6
        IDNO = 7
        r = ctypes.windll.user32.MessageBoxW(
            None,
            text,
            title,
            MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TOPMOST,
        )
        if r == IDYES:
            return "yes"
        if r == IDNO:
            return "no"
        return "no"
    except Exception:
        return "error"


def _wait_named_pipe(timeout_sec: float = 0.15) -> bool:
    """False immediately if the pipe does not exist. Never wait forever."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        WaitNamedPipeW = ctypes.windll.kernel32.WaitNamedPipeW
        WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
        WaitNamedPipeW.restype = ctypes.c_int
        ms = max(1, min(int(timeout_sec * 1000), 1500))
        return bool(WaitNamedPipeW(_pipe_path, ms))
    except Exception:
        return False


def _open_pipe():
    fp = open(_pipe_path, "r+b", buffering=0)
    if not _made_by_administrator(fp.fileno()):
        fp.close()
        raise OSError("another program answered instead of the helper")
    return fp


def _made_by_administrator(fd: int) -> bool:
    """True if Administrators own the pipe, which an ordinary program cannot fake."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    owner, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    get = ctypes.windll.advapi32.GetSecurityInfo
    get.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD] + [ctypes.c_void_p] * 5
    # 6 = SE_KERNEL_OBJECT, 1 = OWNER_SECURITY_INFORMATION
    if get(msvcrt.get_osfhandle(fd), 6, 1, ctypes.byref(owner), None, None, None, ctypes.byref(descriptor)):
        return False
    try:
        known = ctypes.windll.advapi32.IsWellKnownSid
        known.argtypes = [ctypes.c_void_p, ctypes.c_int]
        return bool(known(owner, 26))  # WinBuiltinAdministratorsSid
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(descriptor)


def _open_pipe_timed(timeout_sec: float = 0.5):
    """open() on a wedged pipe can block forever. Bound it with a daemon thread."""
    holder: dict = {"fp": None, "err": None}

    def _run() -> None:
        try:
            holder["fp"] = _open_pipe()
        except Exception as exc:
            holder["err"] = exc

    th = threading.Thread(target=_run, name="tw-pipe-open", daemon=True)
    th.start()
    th.join(max(0.05, float(timeout_sec)))
    if th.is_alive():
        return None
    return holder.get("fp")


def _close_pipe() -> None:
    global _fp
    with _lock:
        _state["connected"] = False
        _state["tcp"] = False
        fp = _fp
        _fp = None
    if fp is not None:
        try:
            fp.close()
        except Exception:
            pass


def send_op(op: str) -> bool:
    """Write one allow-listed JSON op line. Ignore unknown locally too."""
    if op not in ("ping", "status", "dns_start", "dns_stop", "tcp_start", "tcp_stop",
                  "sysmon_start", "sysmon_stop", "shutdown"):
        return False
    with _lock:
        fp = _fp
        connected = bool(_state["connected"])
    if not connected or fp is None:
        return False
    try:
        line = json.dumps({"op": op}, separators=(",", ":")) + "\n"
        with _write_lock:
            fp.write(line.encode("utf-8"))
            fp.flush()
        return True
    except Exception as e:
        _set_error(str(e)[:160])
        _close_pipe()
        return False


def _ingest_line(raw: str) -> None:
    raw = (raw or "").strip()
    if not raw:
        return
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return
    if not isinstance(obj, dict):
        return
    t = obj.get("t")
    with _lock:
        if t == "dns":
            _events.append(obj)
            _state["dns_events_count"] = int(_state["dns_events_count"] or 0) + 1
        elif t == "tcp":
            _ingest_tcp(obj)
        elif t in ("started", "talked"):
            sysmon.note(obj)
        elif t == "status":
            _state["sysmon"] = bool(obj.get("sysmon"))
            _state["sysmon_error"] = str(obj.get("sysmon_error") or "")[:200] or None
            _state["elevated"] = bool(obj.get("elevated", True))
            _state["dns"] = bool(obj.get("dns"))
            _state["log_enabled"] = bool(obj.get("log_enabled"))
            _state["limited"] = bool(obj.get("limited"))
            _state["tcp"] = bool(obj.get("tcp"))
            _state["tcp_limited"] = bool(obj.get("tcp_limited", not obj.get("tcp")))
            if obj.get("tcp_source"):
                _state["tcp_source"] = str(obj.get("tcp_source"))
            _state["tcp_error"] = str(obj.get("tcp_error") or "")[:300] or None
            if obj.get("storm_trips") is not None:
                try:
                    _state["storm_trips"] = int(obj.get("storm_trips") or 0)
                except (TypeError, ValueError):
                    pass
            if obj.get("last_error"):
                _state["last_error"] = str(obj.get("last_error"))[:160]
            if obj.get("events") is not None:
                try:
                    n = int(obj.get("events") or 0)
                    if n > int(_state["dns_events_count"] or 0):
                        _state["dns_events_count"] = n
                except (TypeError, ValueError):
                    pass
            if obj.get("tcp_events") is not None:
                try:
                    n = int(obj.get("tcp_events") or 0)
                    if n > int(_state["tcp_events_count"] or 0):
                        _state["tcp_events_count"] = n
                except (TypeError, ValueError):
                    pass
        elif t == "pong":
            pass
        elif t == "ok" and obj.get("op") == "dns_start":
            _state["dns"] = bool(obj.get("ok", True))
            _state["limited"] = bool(obj.get("limited", False))
            if "tcp" in obj:
                _state["tcp"] = bool(obj.get("tcp"))
            if "tcp_limited" in obj:
                _state["tcp_limited"] = bool(obj.get("tcp_limited"))
        elif t == "ok" and obj.get("op") == "tcp_start":
            _state["tcp"] = bool(obj.get("ok", True))
            _state["tcp_limited"] = bool(obj.get("limited", False))
            if obj.get("source"):
                _state["tcp_source"] = str(obj.get("source"))


def _reader_loop() -> None:
    """Stay connected; reconnect quietly if the helper is still up."""
    buf = b""
    while not _stop.is_set():
        with _lock:
            fp = _fp
            connected = bool(_state["connected"])
        if not connected or fp is None:
            try_connect(timeout=0.15)
            _stop.wait(1.0)
            continue
        try:
            chunk = os.read(fp.fileno(), 4096)
            if not chunk:
                _close_pipe()
                buf = b""
                _stop.wait(0.5)
                continue
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    _ingest_line(line.decode("utf-8", errors="replace"))
                except Exception:
                    pass
        except Exception as e:
            _set_error(str(e)[:160])
            _close_pipe()
            buf = b""
            _stop.wait(0.5)


def _ensure_reader() -> None:
    global _reader_started
    with _lock:
        if _reader_started:
            return
        _reader_started = True
    threading.Thread(target=_reader_loop, name="tw-helper-ipc", daemon=True).start()


def try_connect(timeout: float = 1.5) -> bool:
    """Connect if the helper pipe exists. Never prompts UAC. Never raises."""
    global _fp
    if os.name != "nt" or not _pipe_path:
        return False
    with _lock:
        if _state["connected"] and _fp is not None:
            return True
    if not os.path.isfile(HELPER_SRC):
        _set_error("helper file missing")
        return False
    try:
        wait_s = min(max(0.05, float(timeout)), 1.5)
        if not _wait_named_pipe(wait_s):
            return False
        fp = _open_pipe_timed(min(0.5, wait_s + 0.2))
        if fp is None:
            _set_error("pipe open timed out (helper absent or wedged)")
            return False
        with _lock:
            _fp = fp
            _state["connected"] = True
            _state["elevated"] = True
            _state["last_error"] = None
        _ensure_reader()
        try:
            send_op("status")
            send_op("dns_start")
            send_op("tcp_start")
            if prefs.load()["sysmon"]:
                send_op("sysmon_start")
        except Exception:
            pass
        return True
    except Exception as e:
        _set_error(str(e)[:160])
        _close_pipe()
        return False


def start_with_consent() -> dict[str, Any]:
    """MessageBox then UAC-launch the helper. No = stay on 20s poll."""
    if os.name != "nt":
        return unix_dns.start()
    if try_connect(timeout=0.6):
        return {"ok": True, "already": True, "connected": True, "pipe": PIPE_NAME}
    if not os.path.isfile(HELPER_SRC):
        return {"ok": False, "error": "helper file missing"}

    choice = _message_box_yes_no(CONSENT_TEXT, CONSENT_TITLE)
    if choice != "yes":
        if choice == "error":
            return {"ok": False, "error": "could not show consent dialog"}
        return {
            "ok": False,
            "declined": True,
            "error": "User declined live DNS+TCP helper; using 20s poll",
        }

    global _pipe_path
    try:
        pipe = f"{PIPE_NAME}-{secrets.token_hex(16)}"
        encoded = elevate.encode(_launch_script(os.getpid(), _current_user_sid(), pipe))
        _pipe_path = "\\\\.\\pipe\\" + pipe
        asking = subprocess.Popen(
            elevate.command(encoded, wait_ms=30000),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=clean_ps51_env(),
            creationflags=_CREATE_NO_WINDOW,
        )
    except Exception as e:
        return {"ok": False, "error": str(e)[:160]}

    # Ends when the helper answers, fails or was refused, or nobody answered Windows.
    deadline = time.time() + 150.0
    while time.time() < deadline:
        if try_connect(timeout=0.5):
            return {"ok": True, "launched": True, "connected": True, "pipe": PIPE_NAME}
        code = asking.poll()
        if code == elevate.CANCELLED:
            return {"ok": False, "cancelled": True, "error": "You said no to the Windows permission request."}
        if code is not None:
            return {"ok": False, "error": _LAUNCH_ERRORS.get(code, f"The helper did not start (code {code}).")}
        time.sleep(0.3)
    return {"ok": False, "error": "Windows did not get an answer in time."}


def start_background() -> None:
    """Kick a daemon reader. Never UAC. Never block the caller on the pipe."""
    _ensure_reader()


__all__ = [
    "PIPE_NAME",
    "CONSENT_TITLE",
    "CONSENT_TEXT",
    "status",
    "drain_events",
    "drain_tcp_events",
    "peek_events",
    "tcp_flow_index",
    "tcp_flows_list",
    "try_connect",
    "start_with_consent",
    "start_background",
    "send_op",
]
