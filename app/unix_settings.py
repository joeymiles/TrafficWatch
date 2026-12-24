"""Network settings and the current network on macOS and Linux.

Gives config_drift.py and net_context.py what they get from PowerShell on
Windows, in the same shape. Everything is read without administrator rights.
"""
from __future__ import annotations

import os
import re
import socket
import struct
from typing import Any

import psutil

import unix_sockets

HOSTS_PATH = "/etc/hosts"
_SCUTIL = "/usr/sbin/scutil"
# Links that other software makes for its own use come and go all day.
_PASSING_LINKS = re.compile(r"^(lo|veth|br-|docker|virbr|cni|flannel|cali|vmnet|vmenet|bridge|awdl|llw|anpi|ap\d|gif|stf|utun)")
_VPN_LINKS = re.compile(r"^(utun|tun|tap|wg|ppp|ipsec|tailscale|zt|nordlynx|proton|cscotun|gpd)")


def _no_login(proxy: str) -> str:
    return proxy.rsplit("@", 1)[-1]


def _links() -> list[dict[str, Any]]:
    try:
        stats = psutil.net_if_stats()
    except (OSError, psutil.Error):
        return []
    return [{"name": n, "status": "Up" if s.isup else "Down"} for n, s in stats.items() if not _PASSING_LINKS.match(n)]


def snapshot() -> dict[str, Any]:
    """The settings that programs should not change by themselves. None: could not be read."""
    out: dict[str, Any] = {
        "dns": None, "adapters": _links(), "winhttp_proxy": None, "wininet_proxy": None,
        "fw_profiles": None, "fw_rules": None, "ok": False, "error": None,
    }
    out.update(_mac_snapshot() if unix_sockets.MAC else _linux_snapshot())
    out["ok"] = out["dns"] is not None or out["fw_profiles"] is not None
    if not out["ok"]:
        out["error"] = "no answer from this system"
    return out


# --- macOS ----------------------------------------------------------------

def parse_scutil_dns(text: str) -> list[dict[str, Any]]:
    """The servers for ordinary lookups. The later parts repeat them for each link."""
    text = text.split("DNS configuration (for scoped queries)")[0]
    out = []
    for part in re.split(r"^resolver #\d+$", text, flags=re.M)[1:]:
        servers = re.findall(r"nameserver\[\d+\] : (\S+)", part)
        domain = re.search(r"^\s+domain\s+: (\S+)", part, re.M)
        if servers:
            out.append({"alias": domain[1] if domain else "default", "servers": servers})
    return out


def parse_scutil_proxy(text: str) -> str:
    found = dict(re.findall(r"^\s+(\w+) : (.+)$", text, re.M))
    parts = []
    for kind in ("HTTP", "HTTPS", "SOCKS"):
        if found.get(kind + "Enable") == "1":
            parts.append(f"{kind}={_no_login(found.get(kind + 'Proxy', '?'))}:{found.get(kind + 'Port', '?')}")
    if found.get("ProxyAutoConfigEnable") == "1":
        parts.append("auto=" + _no_login(found.get("ProxyAutoConfigURLString", "?")))
    if found.get("ProxyAutoDiscoveryEnable") == "1":
        parts.append("discovery=on")
    return "; ".join(parts) or "none"


def _mac_snapshot() -> dict[str, Any]:
    dns = unix_sockets.run([_SCUTIL, "--dns"])
    proxy = unix_sockets.run([_SCUTIL, "--proxy"])
    wall = unix_sockets.run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]) or ""
    state = re.search(r"State = (\d)", wall)
    return {
        "dns": parse_scutil_dns(dns) if dns is not None else None,
        "wininet_proxy": parse_scutil_proxy(proxy) if proxy is not None else None,
        "fw_profiles": [{"name": "macOS firewall", "enabled": state[1] != "0"}] if state else None,
    }


def _mac_network() -> dict[str, Any] | None:
    text = unix_sockets.run([_SCUTIL], text="show State:/Network/Global/IPv4\n")
    if text is None:
        return None
    link = re.search(r"PrimaryInterface : (\S+)", text)
    service = re.search(r"PrimaryService : ([0-9A-Fa-f-]+)", text)
    router = re.search(r"Router : (\S+)", text)
    if not link:
        return {}
    # macOS hides the name of a Wi-Fi network from apps, but knows a network again
    # by its router, as it was when this Mac joined.
    mark = re.search(r"NetworkSignature : (.+)", _scutil(f"show State:/Network/Service/{service[1]}/IPv4")) if service else None
    label = re.search(r"UserDefinedName : (.+)", _scutil(f"show Setup:/Network/Service/{service[1]}")) if service else None
    return {
        "iface": link[1], "next_hop": router[1] if router else None,
        "name": mark[1].strip() if mark else None, "kind": label[1].strip() if label else None,
    }


def _scutil(command: str) -> str:
    return unix_sockets.run([_SCUTIL], text=command + "\n") or ""


# --- Linux ----------------------------------------------------------------

def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def parse_resolvectl_dns(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.splitlines():
        m = re.match(r"^(Global|Link \d+ \((.+?)\)):\s*(.*)$", line.strip())
        if m and m[3] and not _PASSING_LINKS.match(m[2] or "-"):
            out.append({"alias": m[2] or "all networks", "servers": m[3].split()})
    return out


def _linux_dns() -> list[dict[str, Any]] | None:
    text = _read("/etc/resolv.conf")
    servers = re.findall(r"^\s*nameserver\s+(\S+)", text or "", re.M)
    if any(s.startswith("127.0.0.5") for s in servers):  # systemd-resolved asks the real servers
        more = unix_sockets.run(["/usr/bin/resolvectl", "dns"])
        if more is not None:
            return parse_resolvectl_dns(more) + [{"alias": "resolv.conf", "servers": servers}]
    return [{"alias": "resolv.conf", "servers": servers}] if text is not None else None


def _linux_proxy() -> str | None:
    parts = []
    for name in re.findall(r"^\s*(?:export\s+)?\"?((?:https?|all|ftp)_proxy=\S+)", _read("/etc/environment") or "", re.M | re.I):
        key, _, value = name.partition("=")
        parts.append(f"{key.lower()}={_no_login(value.strip(chr(34) + chr(39)))}")
    get = ["/usr/bin/gsettings", "get"]
    if os.path.isfile(get[0]):
        mode = (unix_sockets.run([*get, "org.gnome.system.proxy", "mode"], session=True) or "").strip().strip("'")
        if mode == "auto":
            url = unix_sockets.run([*get, "org.gnome.system.proxy", "autoconfig-url"], session=True) or "?"
            parts.append("desktop auto=" + _no_login(url.strip().strip("'")))
        elif mode == "manual":
            for kind in ("http", "https", "socks"):
                host = (unix_sockets.run([*get, f"org.gnome.system.proxy.{kind}", "host"], session=True) or "").strip().strip("'")
                port = (unix_sockets.run([*get, f"org.gnome.system.proxy.{kind}", "port"], session=True) or "").strip()
                if host:
                    parts.append(f"desktop {kind}={_no_login(host)}:{port}")
    return "; ".join(parts) or "none"


def _linux_firewall() -> list[dict[str, Any]] | None:
    """Which firewall services are on. Reading their rules needs administrator rights."""
    out = []
    ufw = _read("/etc/ufw/ufw.conf")
    if ufw is not None:
        out.append({"name": "ufw", "enabled": bool(re.search(r"^\s*ENABLED\s*=\s*yes", ufw, re.M | re.I))})
    for name in ("firewalld", "nftables"):
        shown = unix_sockets.run(["/usr/bin/systemctl", "show", "-p", "LoadState,ActiveState", name + ".service"])
        if shown and "LoadState=loaded" in shown:
            out.append({"name": name, "enabled": "ActiveState=active" in shown})
    return out or None


def _linux_snapshot() -> dict[str, Any]:
    return {"dns": _linux_dns(), "wininet_proxy": _linux_proxy(), "fw_profiles": _linux_firewall()}


def parse_route(text: str) -> tuple[str, str] | None:
    """(link, router) of the default route in /proc/net/route."""
    best = None
    for line in text.splitlines()[1:]:
        p = line.split()
        if len(p) > 7 and p[1] == "00000000" and p[7] == "00000000" and int(p[3], 16) & 1:
            if best is None or int(p[6]) < best[2]:
                best = (p[0], socket.inet_ntoa(struct.pack("<I", int(p[2], 16))), int(p[6]))
    return best[:2] if best else None


def parse_nmcli(text: str) -> list[dict[str, str]]:
    """NAME:TYPE:DEVICE, where a colon inside a name is written as \\:"""
    out = []
    for line in text.splitlines():
        p = [x.replace("\\:", ":").replace("\\\\", "\\") for x in re.split(r"(?<!\\):", line)]
        if len(p) == 3 and p[2]:
            out.append({"name": p[0], "type": p[1], "iface": p[2]})
    return out


def _linux_network() -> dict[str, Any] | None:
    text = _read("/proc/net/route")
    if text is None:
        return None
    route = parse_route(text)
    if route is None:
        return {}
    known = parse_nmcli(unix_sockets.run(
        ["/usr/bin/nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"]) or "")
    here = next((c for c in known if c["iface"] == route[0]), None)
    wifi = bool(here and "wireless" in here["type"])
    return {
        "iface": route[0], "next_hop": route[1], "name": here["name"] if here else None,
        "kind": here["type"] if here else None, "ssid": here["name"] if wifi and here else None,
    }


# --- The current network --------------------------------------------------

def _vpn_links(default: str | None) -> list[str]:
    """macOS always has a few utun links of its own. One counts once it has an ordinary address."""
    try:
        up = psutil.net_if_stats()
        with_address = [n for n, a in psutil.net_if_addrs().items() if any(x.family == socket.AF_INET for x in a)]
    except (OSError, psutil.Error):
        return []
    return sorted(n for n in with_address if _VPN_LINKS.match(n) and (n == default or (n in up and up[n].isup)))


def network() -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False, "profiles": [], "wifi_ssid": None, "interfaces": [], "default_route": None,
        "vpn_ifaces": [], "error": None,
    }
    here = _mac_network() if unix_sockets.MAC else _linux_network()
    if here is None:
        out["error"] = "no answer from this system"
        return out
    out.update(
        ok=True, wifi_ssid=here.get("ssid"), vpn_ifaces=_vpn_links(here.get("iface")),
        interfaces=[{"name": x["name"], "type": "", "media": ""} for x in _links() if x["status"] == "Up"],
    )
    if here.get("iface"):
        out["default_route"] = {"iface": here["iface"], "next_hop": here["next_hop"], "metric": 0}
    if here.get("name"):
        shown = here["kind"] or here["iface"] if unix_sockets.MAC else here["name"]
        out["profiles"] = [{"name": here["name"], "shown": shown, "iface": here["iface"], "category": here["kind"] or ""}]
    return out
