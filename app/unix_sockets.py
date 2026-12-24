"""The socket list on macOS and Linux, read without administrator rights.

macOS: psutil may only look at this user's own programs there. netstat lists
every socket with its process and byte counts, but since macOS 27 it answers
only when a signed program started it, such as the released Traffic Watch app.
nettop, Apple's own tool to show connections, still answers everyone.
Linux: psutil lists every socket, but hides which process owns those of other
users. ss adds the service behind them, and byte counts.
"""
from __future__ import annotations

import functools
import os
import re
import socket
import subprocess
import sys
from typing import Any, NamedTuple

WINDOWS = sys.platform == "win32"
MAC = sys.platform == "darwin"
LINUX = sys.platform.startswith("linux")
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class Address(NamedTuple):
    ip: str
    port: int


class Socket(NamedTuple):
    """Has the names psutil uses, so both can go through the same code."""
    family: int
    type: int
    laddr: Address | None
    raddr: Address | None
    status: str
    pid: int | None
    name: str | None = None  # as the list gives it, often shortened
    received: int | None = None
    sent: int | None = None


def run(cmd: list[str], timeout: float = 5.0, text: str = "", session: bool = False) -> str | None:
    """Output of a system tool that only reads, or None when it failed.

    session: the tool asks the user's own desktop, so it has to know which one.
    """
    env = {**os.environ, **_ENV} if session else _ENV
    try:
        done = subprocess.run(cmd, input=text.encode(), capture_output=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None


@functools.lru_cache(maxsize=1)
def ephemeral_min() -> int:
    """The lowest port this system hands out by itself."""
    if LINUX:
        try:
            with open("/proc/sys/net/ipv4/ip_local_port_range", encoding="ascii") as f:
                low = int(f.read().split()[0])
            return low if low >= 1024 else 49152
        except (OSError, ValueError, IndexError):
            pass
    return 49152


# --- macOS ----------------------------------------------------------------

_MAC_ROW = re.compile(
    r"^(?P<proto>(?:tcp|udp)(?P<ver>46|4|6))\s+\d+\s+\d+\s+(?P<local>\S+)\s+(?P<remote>\S+)\s+"
    r"(?:(?P<state>[A-Z][A-Z_0-9]+)\s+)?(?P<rx>\d+)\s+(?P<tx>\d+)\s+\d+\s+\d+\s+"
    # A program can pick a name that breaks the line. Its connection must still show.
    r"(?:(?P<name>.*):(?P<pid>\d+)\s+[0-9a-f]{5}\s)?"
)
_MAC_STATES = {
    "SYN_RCVD": "SYN_RECV", "SYN_RECEIVED": "SYN_RECV", "FIN_WAIT_1": "FIN_WAIT1", "FIN_WAIT_2": "FIN_WAIT2",
    "CLOSED": "CLOSE", "ESTAB": "ESTABLISHED",
}
# A program picks its own name, so a name can look like the start of a line or hold a line
# break. The whole line has to fit, and the last number in front of the columns is the real one.
_TOP_TIME = r"^\d\d:\d\d:\d\d\.\d{6},"
_TOP_PROGRAM = re.compile(_TOP_TIME + r"(?P<name>.*)\.(?P<pid>\d+),,,(?:\d+,){5},{11}$")
_TOP_ROW = re.compile(
    _TOP_TIME + r"(?P<proto>tcp|udp|quic)(?P<ver>46|4|6) (?P<local>[^,]*?)<->(?P<remote>[^,]*),"
    r"[^,]*,(?P<state>[^,]*),(?P<rx>\d*),(?P<tx>\d*),"
)


def _mac_address(text: str, six: bool) -> Address | None:
    host, port = re.split(r"[.:](?=[^.:]*$)", text, maxsplit=1) if re.search("[.:]", text) else (text, "")
    if not port.isdigit():
        return None  # *.* is a socket that is not in use yet
    host = host.split("%")[0]
    return Address(("::" if six else "0.0.0.0") if host == "*" else host, int(port))


def _mac_socket(m: re.Match, name: str | None, pid: str | None) -> Socket | None:
    six = m["ver"] != "4"
    local = _mac_address(m["local"], six)
    if local is None:
        return None
    tcp = m["proto"].startswith("tcp")
    state = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", m["state"] or "NONE").upper()
    return Socket(
        socket.AF_INET6 if six else socket.AF_INET,
        socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM,
        local, _mac_address(m["remote"], six), _MAC_STATES.get(state, state) if tcp else "NONE",
        int(pid or 0) or None, (name or "").strip() or None, int(m["rx"] or 0), int(m["tx"] or 0),
    )


def parse_netstat(text: str) -> list[Socket]:
    found = (_MAC_ROW.match(line) for line in text.split("\n"))
    return [s for m in found if m and (s := _mac_socket(m, m["name"], m["pid"]))]


def parse_nettop(text: str) -> list[Socket]:
    """A line for each program, followed by lines for its sockets."""
    out, owner = [], None
    for line in text.split("\n"):
        m = _TOP_ROW.match(line)
        if m:
            s = _mac_socket(m, owner and owner["name"], owner and owner["pid"])
            if s:
                out.append(s)
        else:
            owner = _TOP_PROGRAM.match(line)  # none: never blame the program before it
    return out


_netstat_answers = True


def mac_sockets() -> list[Socket] | None:
    """None when neither tool gives anything this code can read, so the caller can fall back."""
    global _netstat_answers
    if _netstat_answers:
        found = parse_netstat(run(["/usr/sbin/netstat", "-anvl"]) or "")
        if found:
            return found
    found = parse_nettop(run(["/usr/bin/nettop", "-L1", "-x", "-n"]) or "")
    _netstat_answers = not found
    return found or None


def same_program(live: str | None, listed: str) -> bool:
    """Is the program that has this number now still the one in the list, whose name may be cut short?"""
    if not live:
        return False
    n = min(len(live), len(listed), 15)
    return live[:n].lower() == listed[:n].lower()


# --- Linux ----------------------------------------------------------------

_UNIT = re.compile(r"cgroup:(\S+)")
_USED = re.compile(r"\bbytes_(received|sent|acked):(\d+)")


def _linux_address(text: str) -> Address | None:
    host, _, port = text.rpartition(":")
    if not port.isdigit():
        return None
    host = host.replace("[", "").replace("]", "").split("%")[0]
    if host.startswith("::ffff:"):
        host = host[7:]
    return Address("::" if host == "*" else host, int(port))


def _service(line: str) -> str | None:
    """snapd for /system.slice/snapd.service. Any user can name services of their own, elsewhere."""
    m = _UNIT.search(line)
    if not m or not m[1].startswith("/system.slice/"):
        return None
    # systemd itself makes the first part that is not a slice. A program can add its own below it.
    unit = next((part for part in m[1].split("/")[1:] if not part.endswith(".slice")), "")
    return unit[: -len(".service")].split("@")[0] or None if unit.endswith(".service") else None


def key(proto: str, local: Any, remote: Any) -> tuple:
    return (proto, local[0], local[1], remote[0] if remote else None, remote[1] if remote else None)


def parse_ss(text: str) -> dict[tuple, dict[str, Any]]:
    out: dict[tuple, dict[str, Any]] = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) < 6 or p[0] not in ("tcp", "udp"):
            continue
        local, remote = _linux_address(p[4]), _linux_address(p[5])
        if local is None:
            continue
        used = {k: int(v) for k, v in _USED.findall(line)}
        counted = p[0] == "tcp" and remote is not None
        at = key(p[0], local, remote)
        out[at] = {
            "service": _service(line) if at not in out else None,  # listed twice: do not guess
            "received": used.get("received", 0) if counted else None,
            "sent": used.get("sent", used.get("acked", 0)) if counted else None,
        }
    return out


def linux_extra() -> dict[tuple, dict[str, Any]]:
    """What ss knows about each socket, by address. Empty when ss is missing."""
    for tool in ("/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"):
        text = run([tool, "-tunaHeiO"])
        if text is not None:
            return parse_ss(text)
    return {}
