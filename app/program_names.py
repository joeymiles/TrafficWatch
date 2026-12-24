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

# Real ones can come without a maker. On Windows, the parts of the system never do.
MAY_BE_UNSIGNED = BROWSERS if unix_sockets.WINDOWS else BROWSERS | DNS_CLIENTS
# Answers of a signature check that settle it: no known maker.
NO_MAKER = frozenset({"notsigned", "hashmismatch", "nottrusted"})


def trusted_name(row: dict[str, Any]) -> str:
    """The name to use before a rule leaves a program alone. Empty when nothing vouches for one.

    On Linux a running program can call itself anything, so its file has to say it. Without a
    file, only systemd can: it names the services of the system.
    """
    if unix_sockets.WINDOWS:
        return _low(row.get("process"))
    if row.get("exe"):
        return _low(str(row["exe"]).rsplit("/", 1)[-1])
    return _low(row.get("process")) if row.get("system_service") is True else ""


def is_any(row: dict[str, Any], names: frozenset[str]) -> bool:
    """For rules that look closer at a program: its own name for itself is enough."""
    return _low(row.get("process")) in names or trusted_name(row) in names


def _low(name: Any) -> str:
    return str(name or "").strip().lower()


def has_no_maker(row: dict[str, Any]) -> bool:
    """No known maker stands behind the file. Not checked yet, or a check that failed, is no answer."""
    auth = row.get("authenticode") or {}
    status = _low(auth.get("status"))
    if auth.get("signed") is True:
        return False
    if status == "skipped":
        return True  # a cloud folder is never checked, and anyone can pick one to run from
    # Windows says "unknown error" both for a maker it does not accept and for a file it could not
    # read. Only the first comes with a name, which can be empty.
    return status in NO_MAKER or (status == "unknownerror" and auth.get("publisher") is not None)


def is_browser(row: dict[str, Any]) -> bool:
    return trusted_name(row) in BROWSERS and not has_no_maker(row)


def is_dns_client(row: dict[str, Any]) -> bool:
    return trusted_name(row) in DNS_CLIENTS and not has_no_maker(row)


def quiet_severity(row: dict[str, Any], names: frozenset[str]) -> str:
    """Low for what may be a real browser that nobody signed. It gets an entry, and never more.

    A file that was changed after it was signed, or whose maker Windows refuses, is no such browser.
    """
    status = _low((row.get("authenticode") or {}).get("status"))
    refused = status == "hashmismatch" or (status == "nottrusted" and unix_sockets.WINDOWS)
    return "low" if trusted_name(row) in names and not refused else "medium"
