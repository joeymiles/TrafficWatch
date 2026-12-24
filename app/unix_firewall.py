"""Blocks one address on macOS (pf) and Linux (nftables), after the system asks the user.

Only a small fixed command runs as administrator, never the app, and only a
checked address and numbers vary in it. It adds rules of its own and changes no
others. The system ends a timed block by itself, also when the app is closed.
Both systems forget these rules when the computer restarts.
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import subprocess
import threading
import time
from typing import Any

import paths
import unix_sockets

PATH = os.path.join(paths.DATA_DIR, "blocks.json")
ANSWER_SEC = 180
SESSION_KEYS = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME")
_lock = threading.RLock()
_why: tuple[float, str] = (float("-inf"), "")


class Cancelled(Exception):
    pass


# --- Can this system block? -----------------------------------------------

def _find(name: str) -> str | None:
    """Only from the system's own folders, because it will run as administrator."""
    return next((p for d in ("/usr/sbin", "/usr/bin", "/sbin", "/bin") if os.path.isfile(p := f"{d}/{name}")), None)


def _is_root() -> bool:
    return os.geteuid() == 0


def unavailable() -> str:
    """Why blocking cannot work here, in words for the user. Empty when it can."""
    global _why
    now = time.monotonic()
    if now - _why[0] > 60:
        _why = (now, _mac_reason() if unix_sockets.MAC else _linux_reason())
    return _why[1]


def _mac_reason() -> str:
    try:
        with open("/etc/pf.conf", encoding="utf-8", errors="replace") as f:
            ready = any(line.split() == ["anchor", '"com.apple/*"'] for line in f)
    except OSError:
        ready = False
    return "" if ready else "Traffic Watch cannot block here, because this Mac's firewall rules were changed from the usual ones."


def _linux_reason() -> str:
    if not _find("nft"):
        return "Traffic Watch cannot block until the nftables package is installed."
    if _is_root():
        return ""
    if not _find("pkexec"):
        return "Traffic Watch cannot block until the pkexec (polkit) package is installed."
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "Traffic Watch can only block from a desktop session, where Linux can ask for your password."
    return ""


def _address(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Only a plain address may go into a script that runs as administrator. An IPv6
    address can carry a "%" part with any text in it, which ipaddress accepts."""
    if "%" in ip:
        raise ValueError("not a plain address")
    return ipaddress.ip_address(ip)


def _is_plain(ip: str) -> bool:
    try:
        return bool(_address(ip))
    except ValueError:
        return False


# --- Linux ----------------------------------------------------------------

_NFT_BASE = """\
add table inet trafficwatch
add set inet trafficwatch out4 { type ipv4_addr; flags timeout; }
add set inet trafficwatch in4 { type ipv4_addr; flags timeout; }
add set inet trafficwatch out6 { type ipv6_addr; flags timeout; }
add set inet trafficwatch in6 { type ipv6_addr; flags timeout; }
add chain inet trafficwatch output { type filter hook output priority 0; policy accept; }
add chain inet trafficwatch input { type filter hook input priority 0; policy accept; }
flush chain inet trafficwatch output
flush chain inet trafficwatch input
add rule inet trafficwatch output ip daddr @out4 drop
add rule inet trafficwatch output ip6 daddr @out6 drop
add rule inet trafficwatch input ip saddr @in4 drop
add rule inet trafficwatch input ip6 saddr @in6 drop
"""


def nft_script(action: str, ip: str, minutes: int = 0, outbound_only: bool = False) -> str:
    """All of it happens, or none of it."""
    addr = _address(ip)
    lines = []
    for way in ("out", "in"):
        name = f"inet trafficwatch {way}{addr.version}"
        # Adding first makes removing work whether or not it was there.
        lines += [f"add element {name} {{ {addr} }}", f"delete element {name} {{ {addr} }}"]
        if action == "apply" and not (way == "in" and outbound_only):
            limit = f" timeout {int(minutes)}m" if minutes else ""
            lines.append(f"add element {name} {{ {addr}{limit} }}")
    return _NFT_BASE + "\n".join(lines) + "\n"


def _linux_change(action: str, ip: str, minutes: int, outbound_only: bool) -> None:
    nft = _find("nft")
    cmd = [str(nft), "-f", "-"] if _is_root() else [str(_find("pkexec")), str(nft), "-f", "-"]
    done = _run(cmd, nft_script(action, ip, minutes, outbound_only))
    if done.returncode == 126 and not _is_root():
        raise Cancelled
    if done.returncode:
        raise OSError(done.stderr.strip()[-200:] or "Linux could not change the firewall.")


# --- macOS ----------------------------------------------------------------

def mac_script(action: str, ip: str, minutes: int = 0, outbound_only: bool = False) -> str:
    """Each address has rules of its own, inside the place that Apple keeps for apps.

    Their label holds a random mark, so that the wait for an older block never ends
    a newer one, and the number to hand back to let the firewall turn off again.
    """
    addr = str(_address(ip))
    place = "com.apple/250.TrafficWatch." + addr.replace(":", "_").replace(".", "_")
    every = "::/0" if ":" in addr else "0.0.0.0/0"
    clear = f"""\
clear_block() {{
  old=$(/sbin/pfctl -a '{place}' -s labels 2>/dev/null | /usr/bin/sed -n 's/.*trafficwatch-[0-9a-f]*-\\([0-9]*\\).*/\\1/p' | /usr/bin/head -n 1)
  /sbin/pfctl -q -a '{place}' -F rules 2>/dev/null
  if [ -n "$old" ]; then /sbin/pfctl -q -X "$old" 2>/dev/null; fi
}}
"""
    if action != "apply":
        return clear + "clear_block\nexit 0\n"
    mark = secrets.token_hex(8)
    script = clear + f"""\
clear_block
hold=$(/sbin/pfctl -E 2>&1 | /usr/bin/sed -n 's/^Token : *\\([0-9]*\\).*/\\1/p')
[ -n "$hold" ] || {{ echo 'the Mac firewall did not turn on' >&2; exit 1; }}
label="trafficwatch-{mark}-$hold"
{{
  echo "block drop out quick from any to {addr} label \\"$label\\""
"""
    if not outbound_only:
        script += f"""  echo "block drop in quick from {addr} to any label \\"$label\\""\n"""
    script += f"""\
}} | /sbin/pfctl -q -a '{place}' -f - || {{ /sbin/pfctl -q -X "$hold"; exit 1; }}
/sbin/pfctl -q -k {every} -k {addr} 2>/dev/null
/sbin/pfctl -q -k {addr} 2>/dev/null
"""
    if minutes:
        script += f"""\
end=$(( $(/bin/date +%s) + {int(minutes) * 60} ))
(
  trap '' HUP
  while [ "$(/bin/date +%s)" -lt "$end" ]; do /bin/sleep 5; done
  if /sbin/pfctl -a '{place}' -s labels 2>/dev/null | /usr/bin/grep -q 'trafficwatch-{mark}-'; then clear_block; fi
) </dev/null >/dev/null 2>&1 &
"""
    return script + "exit 0\n"


_ASK = """\
on run argv
  do shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges
end run"""


def _ask_mac(script: str, text: str) -> subprocess.CompletedProcess:
    if _is_root():
        return _run(["/bin/sh", "-c", script])
    done = _run(["/usr/bin/osascript", "-e", _ASK, script, text])
    if done.returncode and "(-128)" in done.stderr:
        raise Cancelled
    return done


def clear_all() -> bool:
    """Ends every block on macOS, before the app is removed. False when the user says no.
    On Linux the package takes its whole firewall table away."""
    left = list(blocks())
    if not left:
        return True
    parts = ["(\n" + mac_script("remove", ip) + ")\n" for ip in left]
    try:
        done = _ask_mac("".join(parts), "Traffic Watch wants to end its blocks, because you are removing it.")
    except (Cancelled, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def _mac_change(action: str, ip: str, minutes: int, outbound_only: bool) -> None:
    script = mac_script(action, ip, minutes, outbound_only)
    done = _ask_mac(script, f"Traffic Watch wants to {'block' if action == 'apply' else 'stop blocking'} {ip}.")
    if done.returncode:
        raise OSError(done.stderr.strip()[-200:] or "macOS could not change the firewall.")


# --- Both -----------------------------------------------------------------

def _run(cmd: list[str], text: str = "") -> subprocess.CompletedProcess:
    env = {k: os.environ[k] for k in SESSION_KEYS if k in os.environ}
    env.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    return subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=ANSWER_SEC, env=env)


def change(action: str, ip: str, minutes: int = 0, outbound_only: bool = False) -> dict[str, Any]:
    system = "macOS" if unix_sockets.MAC else "Linux"
    why = unavailable()
    if why:
        return {"ok": False, "error": why}
    try:
        (_mac_change if unix_sockets.MAC else _linux_change)(action, ip, minutes, outbound_only)
    except Cancelled:
        return {"ok": False, "cancelled": True, "error": f"You said no to the {system} permission request, so nothing was changed."}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"{system} did not get an answer in time. Nothing was changed."}
    except OSError as exc:
        return {"ok": False, "error": str(exc)[:240]}
    _note(ip, action, minutes, outbound_only)
    return {"ok": True}


def _boot() -> str:
    """Different after every restart, which is when both systems forget the rules."""
    if unix_sockets.MAC:
        return (unix_sockets.run(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"]) or "").strip()
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return ""


def _load() -> dict[str, dict[str, Any]]:
    try:
        with open(PATH, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("boot") != _boot() or not isinstance(data.get("blocks"), dict):
        return {}
    now = time.time()
    return {
        ip: b for ip, b in data["blocks"].items()
        if _is_plain(ip) and isinstance(b, dict) and (b.get("until") is None or float(b["until"]) > now)
    }


def _note(ip: str, action: str, minutes: int, outbound_only: bool) -> None:
    with _lock:
        blocks = _load()
        blocks.pop(ip, None)
        if action == "apply":
            blocks[ip] = {"until": time.time() + minutes * 60 if minutes else None, "outbound_only": outbound_only}
        os.makedirs(os.path.dirname(PATH), exist_ok=True)
        with open(PATH + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"boot": _boot(), "blocks": blocks}, f)
        os.replace(PATH + ".tmp", PATH)


def blocks() -> dict[str, dict[str, Any]]:
    """Blocks this app made that should still be there. Reading the real rules needs administrator rights."""
    with _lock:
        return _load()
