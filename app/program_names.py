"""Program names that rules look at, for Windows, macOS and Linux.

Names on macOS and Linux have no ".exe", and one program can go by several.
"""
from __future__ import annotations

from typing import Any

import unix_sockets

BROWSERS = frozenset({
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe",
    "safari.exe", "chromium.exe", "vivaldi.exe", "waterfox.exe",
} if unix_sockets.WINDOWS else {
    # macOS: the helper or plug-in process is the one that uses the network
    "safari", "com.apple.webkit.networking", "com.apple.safari.networkextension",
    "google chrome", "google chrome helper", "microsoft edge", "microsoft edge helper", "firefox", "plugin-container",
    "brave browser", "brave browser helper", "opera", "opera helper", "vivaldi", "vivaldi helper", "chromium",
    "chromium helper", "arc", "arc helper", "browser helper",
    # Linux
    "chrome", "msedge", "firefox-bin", "firefox-esr", "socket process", "chromium-browser", "brave", "vivaldi-bin",
    "epiphany", "webkitnetworkprocess", "waterfox", "librewolf",
})
# The parts of the system that look up addresses for everyone else
DNS_CLIENTS = frozenset({"svchost.exe", "dnscache", "dns.exe"} if unix_sockets.WINDOWS else {
    "mdnsresponder", "systemd-resolved", "systemd-resolve", "dnsmasq", "unbound", "stubby", "nscd",
})
OFFICE = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe",
    "microsoft word", "microsoft excel", "microsoft powerpoint", "soffice", "soffice.bin", "libreoffice",
})
# Run a script and nothing else. People do not start network programs with these.
SCRIPT_HOSTS = frozenset({"wscript.exe", "cscript.exe", "mshta.exe", "osascript"})
# Part of the system, so they look trustworthy, but they do whatever they are told.
BORROWED_TOOLS = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "msbuild.exe", "installutil.exe", "certutil.exe", "bitsadmin.exe",
    "osascript", "bash", "sh", "zsh", "dash", "ksh", "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional",
    "socat", "perl",
})
# Wait for connections on a computer that nobody touched.
SYSTEM_LISTENERS = frozenset({
    "launchd", "mdnsresponder", "rapportd", "sharingd", "controlcenter", "identityservicesd", "airplayxpchelper",
    "configd", "netbiosd", "remoted", "timed", "wifianalyticsd",
    "systemd", "systemd-resolved", "systemd-resolve", "systemd-networkd", "systemd-timesyncd", "avahi-daemon",
    "networkmanager", "cupsd", "cups-browsed", "chronyd", "dhclient",
})


def is_browser(row: dict[str, Any]) -> bool:
    return str(row.get("process") or "").strip().lower() in BROWSERS
