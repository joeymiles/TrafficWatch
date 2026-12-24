"""Alerts: decides what deserves attention, and remembers what the user decided.

Runs inside the background service after every check, so alerts are recorded
with the window closed. Levels:

- interrupt: a high-confidence threat-list match, or two or more independent
  strong signs from one program. The only level that sends a notification.
- review:    one meaningful sign. A quiet entry in the list.
- record:    routine novelty. History only.

Program and host names come from outside, so they are cleaned and shortened
before they appear in a sentence, and they never influence a level. The same
goes for malware names and the groups linked to them.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import unicodedata
from typing import Any, Callable

import firewall
import history
import own_network
import program_names
import threat_names
import unix_sockets

LEVELS = ("record", "review", "interrupt")
VERDICT_FOR = {"record": "expected", "review": "unsure", "interrupt": "suspicious"}
REVIEW_OPEN_SEC = 24 * 3600
INTERRUPT_OPEN_SEC = 7 * 24 * 3600
APPEAR_GAP_SEC = 300  # a longer silence makes the next sighting a new appearance
EVIDENCE_SEC = 3600  # signs this close together count as one story
SAVE_EVERY_SEC = 60
MAX_IN_MEMORY = 3000

ACTIONABLE = {
    "beacon", "new_listener", "suspicious_path", "baseline_depart", "exfil_ish",
    "dns_rare", "dns_burst", "public_inbound", "new_binary_network",
    "hash_changed_same_publisher", "doh_unusual", "net_context_change",
    "config_drift", "asn_rotating", "combined_threat", "odd_lineage",
    "remote_tool", "router_changed",
}
MACHINE_SIGNS = {"net_context_change", "config_drift", "router_changed"}
# Settings that programs and updates change all the time.
ROUTINE_SETTINGS = ("adapters:", "fw_rules:", "fw_rule_count:")

LIST_WORDS = {
    "feodo_ip": "controlling malware",
    "feodo_recommended": "controlling malware",
    "threatfox_ip": "controlling malware",
    "urlhaus_hosts": "hosting malware",
    "spamhaus_drop": "a network run by criminals",
    "spamhaus_dropv6": "a network run by criminals",
    "tor_exits": "the Tor anonymity network",
}
LIST_NAMES = {
    "feodo_ip": "Feodo Tracker",
    "feodo_recommended": "Feodo Tracker",
    "threatfox_ip": "ThreatFox",
    "urlhaus_hosts": "URLhaus",
    "spamhaus_drop": "Spamhaus DROP",
    "spamhaus_dropv6": "Spamhaus DROP",
    "tor_exits": "Tor exit list",
}
TITLES = {
    "beacon": "{p} is calling the same address at regular intervals",
    "new_listener": "{p} started accepting connections from other devices",
    "suspicious_path": "{p} is running from an unusual folder",
    "baseline_depart": "{p} connected somewhere it does not usually go",
    "exfil_ish": "{p} is sending much more data than usual",
    "dns_rare": "{p} looked up an unusual address",
    "dns_burst": "{p} looked up many addresses very quickly",
    "public_inbound": "Something on the internet connected to {p}",
    "new_binary_network": "{p} used the network for the first time",
    "hash_changed_same_publisher": "The program file for {p} changed",
    "doh_unusual": "{p} is using its own private address lookup",
    "net_context_change": "This computer moved to a different network",
    "config_drift": "A network setting on this computer changed",
    "asn_rotating": "{p} keeps switching between many addresses",
    "combined_threat": "{p} is new and looks out of place",
    "odd_lineage": "{p} was started by a program that rarely does that",
    "multi": "{p} shows several warning signs at once",
    "remote_tool": "{p} can let someone else control this computer",
    "router_changed": "The router on this network was replaced by a different device",
}
REASONS = {
    "beacon": "calls out at regular intervals",
    "new_listener": "accepts connections from other devices",
    "suspicious_path": "runs from an unusual folder",
    "exfil_ish": "sends much more data than usual",
    "dns_rare": "looked up an unusual address",
    "dns_burst": "many quick address lookups",
    "public_inbound": "reached from the internet",
    "new_binary_network": "new on this computer",
    "hash_changed_same_publisher": "its file changed",
    "doh_unusual": "hides its address lookups",
    "asn_rotating": "keeps switching addresses",
    "combined_threat": "new, and out of place",
    "odd_lineage": "started by an unlikely program",
    "baseline_depart": "a new destination for it",
}
# What an attacker would be doing if the sign is not harmless (MITRE ATT&CK).
TECHNIQUES = {
    "beacon": ("T1071", "Application Layer Protocol"),
    "exfil_ish": ("T1041", "Exfiltration Over C2 Channel"),
    "dns_rare": ("T1568", "Dynamic Resolution"),
    "dns_burst": ("T1568.002", "Domain Generation Algorithms"),
    "asn_rotating": ("T1568", "Dynamic Resolution"),
    "doh_unusual": ("T1572", "Protocol Tunneling"),
    "odd_lineage": ("T1059", "Command and Scripting Interpreter"),
    "suspicious_path": ("T1036", "Masquerading"),
    "remote_tool": ("T1219", "Remote Access Tools"),
    "router_changed": ("T1557", "Adversary-in-the-Middle"),
    "feodo_ip": ("T1071", "Application Layer Protocol"),
    "feodo_recommended": ("T1071", "Application Layer Protocol"),
    "threatfox_ip": ("T1071", "Application Layer Protocol"),
    "urlhaus_hosts": ("T1105", "Ingress Tool Transfer"),
    "tor_exits": ("T1090.003", "Multi-hop Proxy"),
}
# Why a listed address on a port the list does not name interrupts after all.
BACKING = {
    "ports": "malware used several ports there",
    "port_kind": "not an ordinary web or mail port",
    "tool": "a system tool that attackers borrow",
    "lists": "on more than one list",
    "beacon": "calls out at regular intervals",
    "suspicious_path": "runs from an unusual folder",
    "signs": "the program shows other warning signs",
}
# Ports where one address can serve many unrelated sites or mailboxes.
SHARED_PORTS = {25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 8080, 8443}
ADVICE = {
    "remote_tool": (
        "Did you, or someone you trust, install this? Then choose I know this. If you do not recognize it, or a "
        "caller asked you to install it, disconnect from the internet and uninstall it."
    ),
    "router_changed": (
        "Did you just replace or add a router? Then choose I know this. If not, someone on this network may be "
        "passing your traffic through their own device. Disconnect, above all on a public network."
    ),
}
SETTING_WORDS = {
    "dns": "address lookup (DNS) servers",
    "winhttp_proxy": "system proxy",
    "wininet_proxy": "internet proxy",
    "fw_profiles": "firewall on or off",
    "hosts_hash": "hosts file",
    "adapters": "network adapters",
    "fw_rules": "firewall rules",
}

_lock = threading.RLock()
_ready = False
_alerts: dict[str, dict[str, Any]] = {}
_mutes: set[str] = set()
_trust: dict[str, dict[str, str]] = {}
_evidence: dict[str, dict[str, dict[str, Any]]] = {}  # program -> sign -> {ts, severity}
_dirty: set[str] = set()
_last_save = 0.0
_moved_at = 0.0  # when this computer last joined another network
_on_interrupt: Callable[[dict[str, Any]], None] | None = None


# --- Names and keys -------------------------------------------------------

def clean_text(value: Any, limit: int = 60) -> str:
    """Make outside text safe to show: no control or direction marks, one line, short."""
    text = "".join(
        ch if unicodedata.category(ch)[0] != "C" else " " for ch in str(value or "")[: limit * 4]
    )
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _low(value: Any) -> str:
    return str(value or "").strip().lower()


def program_key(row: dict[str, Any]) -> str:
    return _low(row.get("exe") or row.get("process") or "?")


def port_class(row: dict[str, Any]) -> str:
    """Which kind of connection this is, so repeats of one thing stay one alert."""
    direction = row.get("direction")
    if direction == "system":
        return "-"
    if direction == "listen" or str(row.get("status") or "").upper() == "LISTEN":
        port, ip = row.get("local_port"), _low(row.get("local_ip"))
        if port is not None and int(port) >= unix_sockets.ephemeral_min():
            if ip in ("127.0.0.1", "::1", "localhost"):
                return "listen:ephemeral"
            signed = (row.get("authenticode") or {}).get("signed") is True
            if signed and ip in ("", "0.0.0.0", "::", "*", "[::]"):
                return "listen:ephemeral-any"
        return "listen:" + ("" if port is None else str(port))
    asn = row.get("asn") or (row.get("geo") or {}).get("asn")
    if asn:
        return f"asn:{asn}"
    port = row.get("remote_port")
    if port is None:
        return "remote:-"
    port = int(port)
    if port in (8080, 8443) or port <= 1024:
        return f"port:{port}"
    return "portclass:ephemeral" if port >= 49152 else "portclass:high"


def alert_id(row: dict[str, Any], sign: str, detail: str = "") -> str:
    if sign == "config_drift":
        return f"(system)|{detail.split(':', 1)[0][:30]}|-|{sign}"
    if sign in MACHINE_SIGNS:
        return f"(system)|0|-|{sign}"
    if sign == "multi":
        return f"{program_key(row)}||program|multi"
    if sign == "intel":
        # One entry per listed address: waving one through must not cover the next.
        return f"{program_key(row)}||ip:{row.get('remote_ip')}|intel"
    if sign == "remote_tool":
        # One entry per tool, wherever it connects. An update that changes its folder is still the same tool.
        return f"{re.sub(r'[0-9]+([._-][0-9]+)+', '#', program_key(row))}||program|{sign}"
    return f"{program_key(row)}||{port_class(row)}|{sign}"


def mute_key(row: dict[str, Any]) -> str:
    return f"mute|{program_key(row)}|{port_class(row)}"


def trust_key(exe: Any, signer: Any, file_hash: Any) -> str:
    return "|".join((_low(exe), _low(signer), _low(file_hash)))


def signature(auth: dict[str, Any] | None) -> str:
    """signed, unsigned, pending or unknown. Only a clear answer counts as unsigned."""
    auth = auth or {}
    status = _low(auth.get("status"))
    if auth.get("signed") is True:
        return "signed"
    if status in program_names.NO_MAKER:
        return "unsigned"
    return "pending" if status in ("pending", "checking") else "unknown"


def is_trusted(row: dict[str, Any]) -> bool:
    exe = _low(row.get("exe"))
    if not exe:
        return False
    signer = _low((row.get("authenticode") or {}).get("publisher") or row.get("publisher_hint"))
    file_hash = _low(row.get("exe_sha256"))
    with _lock:
        for item in _trust.values():
            if item["exe"] != exe or item.get("signer", "") != signer:
                continue
            if item.get("hash") and item["hash"] != file_hash:
                continue  # a changed file has to be trusted again
            return True
    return False


# --- Levels ---------------------------------------------------------------

# Low: the program is named like a browser, but has no known maker. That is worth an entry, never more.
QUIET_WHEN_LOW = ("dns_burst", "doh_unusual")


def strong_group(sign: str, severity: str, sig: str) -> str | None:
    """The independent kind of evidence a sign gives, or None when it is weak alone."""
    if sign == "combined_threat":
        return "program"
    if sign == "suspicious_path":
        return "program" if severity in ("medium", "high") and sig == "unsigned" else None
    if sign in ("new_binary_network", "hash_changed_same_publisher"):
        return "program" if sig == "unsigned" else None
    if sign == "odd_lineage":
        return "parent"
    if sign in ("beacon", "asn_rotating"):
        return None if sig == "signed" else "pattern"
    if sign == "exfil_ish":
        return "upload"
    if sign in QUIET_WHEN_LOW and severity == "low":
        return None
    if sign == "dns_burst":
        return "lookups"
    if sign == "dns_rare":
        return "lookups" if sig != "signed" and severity in ("medium", "high") else None
    if sign == "doh_unusual":
        return None if sig == "signed" else "lookups"
    if sign == "intel_medium":
        return "list"
    return None


def sign_level(sign: str, severity: str, row: dict[str, Any], detail: str = "") -> str:
    """Level for one sign on its own."""
    sig = signature(row.get("authenticode"))
    if sign == "config_drift":
        return "record" if detail.startswith(ROUTINE_SETTINGS) else "review"
    if sign in ("net_context_change", "baseline_depart"):
        return "record"
    if sign == "remote_tool":
        return "review"
    if sign == "router_changed":
        return "interrupt" if severity == "high" else "review"
    if sign == "public_inbound":
        sure = row.get("direction_basis") == "confirmed" or "confirmed listener" in detail
        return "review" if sure and sig == "unsigned" else "record"
    if sign == "new_listener":
        local = _low(row.get("local_ip")) in ("127.0.0.1", "::1", "localhost")
        return "review" if severity == "high" and not local and sig in ("unsigned", "unknown") else "record"
    if sign in QUIET_WHEN_LOW and severity == "low":
        return "record" if sig == "signed" else "review"
    if strong_group(sign, severity, sig):
        return "review"
    return "record"


def interrupts(groups: set[str], sig: str) -> bool:
    """Two independent strong signs. Known publishers upload and look things up in bulk."""
    if len(groups) < 2:
        return False
    return sig != "signed" or bool(groups & {"parent", "list", "program"})


def other_port(intel: dict[str, Any]) -> bool:
    """The address is listed, but only for another port than this connection uses."""
    return intel.get("port_match") is False and intel.get("severity") != "high"


def backing(row: dict[str, Any], signs: dict[str, dict[str, Any]]) -> list[str]:
    """What else is wrong with a connection to another port of a listed address.

    Malware moves to other ports, but an innocent site can share the address. That is
    only likely for a program from a known maker, on an ordinary port, with no other sign.
    """
    intel, sig = row.get("intel") or {}, signature(row.get("authenticode"))
    found = []
    if sig == "unsigned":
        found.append("unsigned")  # the reasons already say so
    if len(intel.get("listed_ports") or []) > 1:
        found.append("ports")
    if row.get("remote_port") not in SHARED_PORTS:
        found.append("port_kind")
    if program_names.is_any(row, program_names.BORROWED_TOOLS):
        found.append("tool")
    if len(intel.get("lists") or []) > 1:
        found.append("lists")
    found += [s for s in ("beacon", "suspicious_path") if s in signs]
    if any(strong_group(s, e["severity"], sig) for s, e in signs.items()
           if s not in ("intel_medium", "beacon", "suspicious_path")):
        found.append("signs")
    return found


# --- Wording --------------------------------------------------------------

def _program_name(p: dict[str, Any]) -> str:
    name = clean_text(p.get("process"), 40)
    return name if name and name != "?" else "A program that has closed"


def _list_words(intel: dict[str, Any]) -> str:
    lists = [x for x in intel.get("lists") or [] if isinstance(x, str)]
    malware = intel.get("malware")
    if malware and intel.get("said_by") in LIST_WORDS:
        words = "spreading malware" if intel.get("spreads") else LIST_WORDS[intel["said_by"]]
        return words.replace("malware", f"{clean_text(malware, 40)} malware")
    return next((LIST_WORDS[x] for x in lists if x in LIST_WORDS), "malicious activity")


def describe(p: dict[str, Any]) -> tuple[str, list[str]]:
    """One sentence for what happened, and short reasons why it matters."""
    sign = str(p.get("signal_id") or "")
    name = _program_name(p)
    why: list[str] = []
    if sign == "intel":
        intel = p.get("intel") or {}
        lists = [x for x in intel.get("lists") or [] if isinstance(x, str)]
        words = _list_words(intel)
        verb = "is contacting" if p.get("direction") != "inbound" else "was contacted by"
        if words.startswith(("a ", "the ")):
            title = f"{name} {verb} {words}"
        else:
            title = f"{name} {verb} an address reported for {words}"
        named = sorted({LIST_NAMES.get(x, "a threat list") for x in lists})
        sure = f" ({intel['confidence']}% confidence)" if named == ["ThreatFox"] and intel.get("confidence") else ""
        why.append("on " + " and ".join(named[:2]) + sure if named else "on a threat list")
        if intel.get("port_match") is False:
            why.append(f"reported for port {intel.get('listed_port')}, but this is port {p.get('remote_port')}")
            why += [BACKING[b] for b in p.get("backing") or [] if b in BACKING][:1]
    elif sign == "config_drift":
        field = str(p.get("signal_detail") or "").split(":", 1)[0]
        title = TITLES[sign]
        why.append("changed: " + SETTING_WORDS.get(field, "a network setting"))
    elif sign == "router_changed":
        title = TITLES[sign]
        why.append("its hardware address changed")
        if p.get("signal_severity") == "high":
            why.append("the new one belonged to another device here before")
    elif sign == "remote_tool":
        tool = clean_text(p.get("signal_detail"), 40)
        title = TITLES[sign].replace("{p}", tool)
        why.append(f"{name} is a known remote-control program")
    else:
        text = TITLES.get(sign, "{p} did something unusual")
        if sign == "new_listener" and _low(p.get("local_ip")) in ("127.0.0.1", "::1", "localhost"):
            text = "{p} started accepting connections from this computer only"
        title = text.replace("{p}", name)
        if sign == "multi":
            why += [REASONS[s] for s in p.get("signs") or [] if s in REASONS]
        if sign == "multi" and "intel_medium" in (p.get("signs") or []):
            why.append("on a threat list")
    sig = signature(p.get("authenticode"))
    if sign not in MACHINE_SIGNS:
        packaged = (p.get("authenticode") or {}).get("kind") == "package"
        if sig == "unsigned":
            why.append("not installed by the package manager" if packaged else "not signed by a known maker")
        elif sig == "signed":
            maker = clean_text((p.get("authenticode") or {}).get("publisher"), 40)
            words = "from the {}" if packaged else "signed by {}"
            why.append(words.format(maker) if maker else "signed")
        if sign != "multi" and sign in REASONS and len(why) < 2 and p.get("remote_ip"):
            why.append("address: " + clean_text(p.get("hostname") or p.get("remote_ip"), 50))
    out: list[str] = []
    for item in why:
        if item not in out:
            out.append(item)
    return title, out[:4]


def about(p: dict[str, Any]) -> list[dict[str, str]]:
    """Background for the details: the malware, who is linked to it, and the technique."""
    sign, intel = str(p.get("signal_id") or ""), p.get("intel") or {}
    out: list[dict[str, str]] = []

    def add(label: str, text: str | None) -> None:
        if text:
            out.append({"label": label, "text": text})

    # Never the lists behind a "multi" card's address: that card is about the program's own signs.
    entry = threat_names.lookup(intel.get("malware")) if sign == "intel" else None
    if sign == "intel":
        add("Malware", clean_text(intel.get("malware"), 40))
    if entry:
        add("Linked groups", threat_names.groups_sentence(entry))
        add("About this malware", entry["url"])
    keys = [str(intel.get("said_by") or ""), *(intel.get("lists") or [])] if sign == "intel" else [sign]
    if sign == "multi":
        keys = [s for s in p.get("signs") or [] if s in TECHNIQUES]
    if "threatfox_ip" in keys[:1] and intel.get("spreads"):
        keys = ["urlhaus_hosts"]
    found = list(dict.fromkeys(TECHNIQUES[k] for k in keys if k in TECHNIQUES))
    for tid, name in found[: 4 if sign == "multi" else 1]:
        add("Can be a sign of", f"{name} (ATT&CK {tid})")
    return out


def _can_block(p: dict[str, Any]) -> bool:
    if p.get("signal_id") in MACHINE_SIGNS or p.get("private_remote") or firewall.unavailable():
        return False
    return firewall.validate_ip(str(p.get("remote_ip") or ""))[0]


def _shown(p: dict[str, Any]) -> str | None:
    """Everything a router card is about. An answer counts only for the card that was on screen."""
    if p.get("signal_id") != "router_changed":
        return None
    return "|".join(str(p.get(k) or "") for k in ("signal_digest", "signal_severity", "signal_detail"))


def can_end(p: dict[str, Any]) -> bool:
    """There is one program behind this alert, and it is known well enough to check before ending it."""
    return bool(p.get("exe") and p.get("process")) and isinstance(p.get("pid"), int) and p["pid"] > 4


def public_view(a: dict[str, Any]) -> dict[str, Any]:
    """What the window, and later an AI, sees for one alert."""
    title, why = describe(a["payload"])
    blockable = _can_block(a["payload"])
    return {
        "id": a["id"],
        "level": a["level"],
        "verdict": a["verdict"],
        "verdict_by": a["verdict_by"],
        "state": a["state"],
        "summary": title,
        "why": why,
        "about": about(a["payload"]),
        "shown": _shown(a["payload"]),
        "advice": ADVICE.get(str(a["payload"].get("signal_id"))),
        "first_seen": a["first_seen"],
        "last_seen": a["last_seen"],
        "count": a["count"],
        "quiet_until": a["quiet_until"],
        "can_block": blockable,
        "recommended": "block" if blockable and a["level"] == "interrupt" else "details",
        "payload": a["payload"],
    }


# --- Storage --------------------------------------------------------------

_COLUMNS = {
    "level": "TEXT",
    "verdict": "TEXT",
    "verdict_by": "TEXT",
    "notified_at": "REAL",
    "quiet_until": "REAL",
}


def init() -> None:
    global _ready
    with _lock:
        if _ready:
            return
        history.init()
        with history._lock:
            c = history._connect()
            have = {r["name"] for r in c.execute("PRAGMA table_info(alerts)")}
            for name, kind in _COLUMNS.items():
                if name not in have:
                    c.execute(f"ALTER TABLE alerts ADD COLUMN {name} {kind}")
            c.execute(
                "CREATE TABLE IF NOT EXISTS alert_rules ("
                "kind TEXT NOT NULL, key TEXT NOT NULL, data TEXT, created REAL NOT NULL, "
                "PRIMARY KEY (kind, key))"
            )
            c.commit()
            rules = c.execute("SELECT kind, key, data FROM alert_rules").fetchall()
            rows = c.execute(
                "SELECT * FROM alerts ORDER BY last_seen DESC LIMIT ?", (MAX_IN_MEMORY,)
            ).fetchall()
        for r in rules:
            if r["kind"] == "mute":
                _mutes.add(r["key"])
            elif r["kind"] == "trust":
                _trust[r["key"]] = json.loads(r["data"] or "{}")
        for r in rows:
            _alerts[r["id"]] = _from_db(r)
        _ready = True
    save(force=True)


def _from_db(r: Any) -> dict[str, Any]:
    try:
        payload = json.loads(r["payload"] or "{}")
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    a = {
        "id": r["id"],
        "first_seen": float(r["first_seen"]),
        "last_seen": float(r["last_seen"]),
        "count": int(r["count"]),
        "state": r["state"] if r["state"] in ("active", "stale", "ack", "muted") else "stale",
        "payload": payload,
        "level": r["level"],
        "verdict": r["verdict"],
        "verdict_by": r["verdict_by"] or "auto",
        "notified_at": r["notified_at"],
        "quiet_until": r["quiet_until"],
    }
    if a["level"] not in LEVELS:  # written before levels existed: keep it, but do not reopen it
        sign = str(payload.get("signal_id") or a["id"].rsplit("|", 1)[-1])
        payload.setdefault("signal_id", sign)
        if sign == "intel":
            a["level"] = "interrupt" if (payload.get("intel") or {}).get("severity") == "high" else "review"
        else:
            a["level"] = sign_level(
                sign, str(payload.get("signal_severity") or ""), payload, str(payload.get("signal_detail") or "")
            )
        a["verdict"] = "expected" if a["state"] in ("ack", "muted") else VERDICT_FOR[a["level"]]
        a["verdict_by"] = "user" if a["state"] in ("ack", "muted") else "auto"
        if a["state"] == "active":
            a["state"] = "stale"
        _dirty.add(a["id"])
    return a


def save(force: bool = False) -> None:
    """Write changed alerts. Repeats alone are written about once a minute."""
    global _last_save
    now = time.time()
    with _lock:
        if not _dirty or (not force and now - _last_save < SAVE_EVERY_SEC):
            return
        ids = [i for i in _dirty if i in _alerts]
        rows = [
            (
                a["id"], a["first_seen"], a["last_seen"], a["count"], a["state"],
                json.dumps(history._sanitize_payload(a["payload"]), separators=(",", ":")),
                a["level"], a["verdict"], a["verdict_by"], a["notified_at"], a["quiet_until"],
            )
            for a in (_alerts[i] for i in ids)
        ]
        with history._lock:
            c = history._connect()
            c.executemany(
                "INSERT OR REPLACE INTO alerts(id, first_seen, last_seen, count, state, payload, "
                "level, verdict, verdict_by, notified_at, quiet_until) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            c.commit()
        _dirty.clear()
        _last_save = now


def _save_rule(kind: str, key: str, data: dict[str, Any] | None, on: bool) -> None:
    with history._lock:
        c = history._connect()
        if on:
            c.execute(
                "INSERT OR REPLACE INTO alert_rules(kind, key, data, created) VALUES (?,?,?,?)",
                (kind, key, json.dumps(data or {}), time.time()),
            )
        else:
            c.execute("DELETE FROM alert_rules WHERE kind=? AND key=?", (kind, key))
        c.commit()


def forget_all() -> None:
    """After the user clears history. Mutes and trusted programs are settings, so they stay."""
    with _lock:
        _alerts.clear()
        _evidence.clear()
        _dirty.clear()


def on_interrupt(fn: Callable[[dict[str, Any]], None] | None) -> None:
    global _on_interrupt
    _on_interrupt = fn


# --- Every check ----------------------------------------------------------

_KEEP = (
    "process", "exe", "pid", "remote_ip", "remote_port", "local_port", "local_ip",
    "direction", "direction_basis", "status", "proto", "risk", "intel", "signals",
    "lat", "lon", "country", "city", "hostname", "authenticode", "publisher_hint",
    "exe_sha256", "asn", "parent_process",
)


def _payload(row: dict[str, Any], sign: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    p = {k: row.get(k) for k in _KEEP}
    p["private_remote"] = bool(row.get("private_remote"))
    if row.get("remote_ip"):
        # Decided now, because this PC can be on another network when it is read.
        p["at_home"] = own_network.has(row["remote_ip"])
    p["signal_id"] = sign
    p.update(extra or {})
    return p


def process(rows: list[dict[str, Any]], now: float | None = None) -> dict[str, Any]:
    """Update alerts from one check. Returns what the first screen needs."""
    global _moved_at
    init()
    own_network.current()  # at every check, so no network this PC was on is missed
    now = time.time() if now is None else now
    if any(s.get("id") == "net_context_change" for r in rows for s in r.get("signals") or []):
        _moved_at = now
    fresh: list[dict[str, Any]] = []
    with _lock:
        urgent = False
        best: dict[str, tuple[str, dict[str, Any]]] = {}
        programs: dict[str, dict[str, Any]] = {}
        moved: list[tuple[str, dict[str, Any], bool]] = []  # listed addresses, reached on another port
        for row in rows:
            key = program_key(row)
            sig = signature(row.get("authenticode"))
            trusted = is_trusted(row)
            muted = mute_key(row) in _mutes
            intel = row.get("intel") or {}
            seen = _evidence.setdefault(key, {}) if key != "?" else {}
            if intel.get("hit"):
                if key == "?" and _refresh_closed(row, now):
                    continue
                level = "interrupt" if intel.get("severity") == "high" else "review"
                if level == "review":
                    seen["intel_medium"] = {"ts": now, "severity": "medium"}
                    if muted or trusted:
                        level = "record"
                _offer(best, alert_id(row, "intel"), level, _payload(row, "intel"))
                if other_port(intel):
                    moved.append((key, row, muted or trusted))
            for s in row.get("signals") or []:
                sign, severity = str(s.get("id") or ""), str(s.get("severity") or "")
                if sign not in ACTIONABLE:
                    continue
                detail = str(s.get("detail") or "")
                if sign not in MACHINE_SIGNS and not muted:
                    seen[sign] = {"ts": now, "severity": severity}
                level = sign_level(sign, severity, row, detail)
                if sign == "config_drift" and detail.startswith("dns:") and now - _moved_at < 600:
                    level = "record"  # another network brings its own DNS servers, once
                    _moved_at = 0.0
                if (muted or trusted) and sign != "router_changed":
                    level = "record"
                extra = {"signal_label": s.get("label"), "signal_detail": detail[:300], "signal_severity": severity}
                if s.get("digest"):
                    extra["signal_digest"] = s["digest"]
                _offer(best, alert_id(row, sign, detail), level, _payload(row, sign, extra))
            if key != "?" and row.get("direction") != "system":
                keep = programs.get(key)
                if keep is None or (not _can_block(keep) and _can_block(row)):
                    programs[key] = row

        for key, row, quiet in moved:
            seen = _evidence.get(key, {})
            more = backing(row, {s: e for s, e in seen.items() if now - e["ts"] < EVIDENCE_SEC})
            if more:
                if not quiet:
                    seen.pop("intel_medium", None)  # this alert tells the whole story
                level = "review" if quiet else "interrupt"
                _offer(best, alert_id(row, "intel"), level, _payload(row, "intel", {"backing": more}))

        for key, row in programs.items():
            signs = {s: e for s, e in _evidence.get(key, {}).items() if now - e["ts"] < EVIDENCE_SEC}
            if not signs:
                _evidence.pop(key, None)
                continue
            _evidence[key] = signs
            sig = signature(row.get("authenticode"))
            groups = {g for s, e in signs.items() if (g := strong_group(s, e["severity"], sig))}
            if interrupts(groups, sig):
                level = "review" if is_trusted(row) else "interrupt"
                named = [s for s, e in signs.items() if strong_group(s, e["severity"], sig)]
                extra = {"signs": sorted(named), "groups": sorted(groups)}
                _offer(best, alert_id(row, "multi"), level, _payload(row, "multi", extra))

        for aid, (level, payload) in best.items():
            alert, changed = _touch(aid, level, payload, now)
            urgent = urgent or changed
            urgent = _tell(alert, fresh, now) or urgent
        for alert in _relevel_pending(programs):
            urgent = _tell(alert, fresh, now) or urgent
        if len(_alerts) > MAX_IN_MEMORY + 500:
            save(force=True)
            for old in sorted(_alerts.values(), key=lambda a: a["last_seen"])[:500]:
                if old["state"] not in ("ack", "muted"):
                    _alerts.pop(old["id"], None)
        save(force=urgent)
        result = overview(rows, now)
    for view in fresh:
        if _on_interrupt:
            try:
                _on_interrupt(view)
            except Exception as exc:
                print(f"  Notification failed: {type(exc).__name__}", flush=True)
    return result


def _tell(alert: dict[str, Any], fresh: list[dict[str, Any]], now: float) -> bool:
    if alert["level"] != "interrupt" or alert["state"] != "active" or alert["notified_at"]:
        return False
    alert["notified_at"] = now
    fresh.append(public_view(alert))
    return True


def _offer(best: dict, aid: str, level: str, payload: dict[str, Any]) -> None:
    """Several rows can carry the same alert; keep the most serious one."""
    old = best.get(aid)
    if old is None or LEVELS.index(level) > LEVELS.index(old[0]):
        best[aid] = (level, payload)


def _refresh_closed(row: dict[str, Any], now: float) -> bool:
    """A closing connection loses its program name. Do not report it a second time."""
    for a in _alerts.values():
        p = a["payload"]
        if p.get("signal_id") == "intel" and p.get("remote_ip") == row.get("remote_ip") and now - a["last_seen"] < 600:
            a["last_seen"] = now
            _dirty.add(a["id"])
            return True
    return False


def _touch(aid: str, level: str, payload: dict[str, Any], now: float) -> tuple[dict[str, Any], bool]:
    a = _alerts.get(aid)
    if a is None:
        a = {
            "id": aid, "first_seen": now, "last_seen": now, "count": 1, "state": "active",
            "payload": payload, "level": level, "verdict": VERDICT_FOR[level],
            "verdict_by": "auto", "notified_at": None, "quiet_until": None,
        }
        _alerts[aid] = a
        _carry_old_answer(a)
        _dirty.add(aid)
        return a, True
    old = a["payload"]
    if payload["signal_id"] == "intel" and LEVELS.index(level) < LEVELS.index(a["level"]):
        # Another port of the same address: keep what the level is based on.
        payload = {**payload, **{k: old.get(k) for k in ("intel", "remote_port", "backing")}}
    if payload["signal_id"] == "router_changed":
        known = old.get("known_digests") or {}  # router -> the level the user accepted it at
        accepted = known.get(payload.get("signal_digest"))
        if accepted in LEVELS and LEVELS.index(level) <= LEVELS.index(accepted):
            return a, False  # the user knows this router; never let it replace what is open
        payload["known_digests"] = known
    changed = False
    gap = now - a["last_seen"]
    if gap > APPEAR_GAP_SEC:
        a["count"] += 1
    if a["state"] == "stale":
        a["state"], changed = "active", True
    elif a["state"] in ("ack", "muted"):
        worse = LEVELS.index(level) > LEVELS.index(a["level"])
        more = set(payload.get("groups") or []) - set(a["payload"].get("groups") or [])
        block_over = a["quiet_until"] is not None and now > a["quiet_until"]
        # Knowing one settings change says nothing about the next one.
        other = payload.get("signal_id") in ("config_drift", "router_changed") and (
            not payload.get("signal_digest")
            or payload["signal_digest"] != a["payload"].get("signal_digest")
        )
        if worse or more or block_over or other:
            a.update(state="active", quiet_until=None, notified_at=None, verdict_by="auto")
            changed = True
        else:
            payload = {**payload, "groups": a["payload"].get("groups")} if "groups" in payload else payload
            level = a["level"]
    if a["state"] == "active" and level != a["level"]:
        # One story does not get calmer while it is still open, unless it was only pending.
        if LEVELS.index(level) > LEVELS.index(a["level"]) or a["payload"].get("pending"):
            a["level"], changed = level, True
    if a["verdict_by"] == "auto":
        a["verdict"] = VERDICT_FOR[a["level"]]
    if a["payload"].get("blocked_ip"):
        payload["blocked_ip"] = a["payload"]["blocked_ip"]  # undo must lift that block
    old = a["payload"]
    if old.get("remote_ip") == payload.get("remote_ip") and old.get("at_home", ":" in str(old.get("remote_ip") or "")):
        payload["at_home"] = True  # it was a device at home, or may have been: older records do not say
    a["last_seen"], a["payload"] = now, payload
    _dirty.add(aid)
    return a, changed


def _carry_old_answer(a: dict[str, Any]) -> None:
    """Older versions filed list matches per network. Keep an answer given for this address."""
    p = a["payload"]
    if p.get("signal_id") != "intel":
        return
    old = _alerts.get(f"{program_key(p)}||{port_class(p)}|intel")
    if old and old["state"] in ("ack", "muted") and old["payload"].get("remote_ip") == p.get("remote_ip"):
        a.update(state=old["state"], verdict="expected", verdict_by="user")


def _relevel_pending(programs: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Signs that fire once can arrive before the signature check. Judge them again after it."""
    raised = []
    for a in _alerts.values():
        p = a["payload"]
        if a["state"] != "active" or signature(p.get("authenticode")) != "pending":
            continue
        row = programs.get(program_key(p))
        if row is None or signature(row.get("authenticode")) == "pending":
            continue
        p["authenticode"] = row.get("authenticode")
        if p.get("signal_id") in ("intel", "multi"):
            quiet = is_trusted(row) or mute_key(p) in _mutes
            if other_port(p.get("intel") or {}) and signature(p["authenticode"]) == "unsigned" and not quiet:
                p["backing"], a["level"] = ["unsigned"], "interrupt"
                if a["verdict_by"] == "auto":
                    a["verdict"] = VERDICT_FOR["interrupt"]
                _dirty.add(a["id"])
                raised.append(a)
            continue
        level = sign_level(
            str(p.get("signal_id")), str(p.get("signal_severity") or ""), p, str(p.get("signal_detail") or "")
        )
        if is_trusted(row) or mute_key(p) in _mutes:
            level = "record"
        a["level"] = level
        if a["verdict_by"] == "auto":
            a["verdict"] = VERDICT_FOR[level]
        _dirty.add(a["id"])
    return raised


# --- Reading --------------------------------------------------------------

def open_alerts(now: float | None = None) -> list[dict[str, Any]]:
    """Alerts that still need the user, most serious first."""
    init()
    now = time.time() if now is None else now
    with _lock:
        live = [
            a for a in _alerts.values()
            if a["state"] == "active"
            and (
                (a["level"] == "interrupt" and now - a["last_seen"] < INTERRUPT_OPEN_SEC)
                or (a["level"] == "review" and now - a["last_seen"] < REVIEW_OPEN_SEC)
            )
        ]
        # The combined card already lists a program's single signs.
        told = {program_key(a["payload"]) for a in live if a["payload"].get("signal_id") == "multi"}
        live = [
            a for a in live
            if a["payload"].get("signal_id") in ("multi", "intel") or program_key(a["payload"]) not in told
        ]
        live.sort(key=lambda a: (LEVELS.index(a["level"]), a["last_seen"]), reverse=True)
        return [public_view(a) for a in live[:100]]


def get(aid: str) -> dict[str, Any] | None:
    init()
    with _lock:
        a = _alerts.get(aid)
        return public_view(a) if a else None


def list_alerts(max_age_sec: float = 21 * 86400.0, limit: int = 300) -> list[dict[str, Any]]:
    """Everything recorded, newest first, including handled and history-only entries."""
    init()
    cutoff = time.time() - max_age_sec
    with _lock:
        rows = sorted(
            (a for a in _alerts.values() if a["last_seen"] >= cutoff),
            key=lambda a: a["last_seen"], reverse=True,
        )
        return [public_view(a) for a in rows[:limit]]


def overview(rows: list[dict[str, Any]], now: float | None = None) -> dict[str, Any]:
    items = open_alerts(now)
    online = {
        program_key(r) for r in rows
        if r.get("remote_ip") and r.get("direction") != "listen" and program_key(r) != "?"
        and not _low(r.get("remote_ip")).startswith("127.") and r.get("remote_ip") != "::1"
    }
    act = sum(a["level"] == "interrupt" for a in items)
    return {
        "state": "act" if act else "look" if items else "clear",
        "programs": len(online),
        "interrupts": act,
        "reviews": len(items) - act,
        "alerts": items,
    }


# --- The user's decisions -------------------------------------------------

def _decide(aid: str, **change: Any) -> dict[str, Any] | None:
    init()
    with _lock:
        a = _alerts.get(aid)
        if a is None:
            return None
        a.update(change)
        _dirty.add(aid)
        save(force=True)
        return public_view(a)


class Changed(Exception):
    """The alert is now about something else than what the user was shown."""


def _check_shown(a: dict[str, Any] | None, shown: Any) -> None:
    if a and a["payload"].get("signal_id") == "router_changed" and _shown(a["payload"]) != shown:
        raise Changed


def mark_known(aid: str, shown: Any = None) -> dict[str, Any] | None:
    """'I know this': expected from now on, for exactly this alert."""
    with _lock:
        a = _alerts.get(aid)
        _check_shown(a, shown)
        if a and a["payload"].get("signal_id") == "router_changed":
            p = a["payload"]
            digest = p.get("signal_digest")
            if digest:
                level = sign_level("router_changed", str(p.get("signal_severity") or ""), p)
                p["known_digests"] = dict([*(p.get("known_digests") or {}).items(), (digest, level)][-10:])
    return _decide(aid, state="ack", verdict="expected", verdict_by="user", quiet_until=None)


def mark_blocked(aid: str, ip: str, minutes: int | None) -> dict[str, Any] | None:
    """Handled by a block. If it is still going on after the block ends, it opens again."""
    until = time.time() + minutes * 60 if minutes else None
    with _lock:
        a = _alerts.get(aid)
        if a is None:
            return None
        a["payload"]["blocked_ip"] = ip
        return _decide(aid, state="ack", verdict="suspicious", verdict_by="user", quiet_until=until)


def mark_ended(aid: str) -> dict[str, Any] | None:
    """Handled by ending the program. If it comes back, the alert opens again."""
    return _decide(aid, state="ack", verdict="suspicious", verdict_by="user", quiet_until=time.time() + 60)


def reopen(aid: str) -> dict[str, Any] | None:
    """Undo a decision. The alert goes back to its automatic verdict."""
    with _lock:
        a = _alerts.get(aid)
        if a is None:
            return None
        set_mute(mute_key(a["payload"]), False)
        a["payload"].pop("blocked_ip", None)
        a["payload"].pop("known_digests", None)
        return _decide(aid, state="active", verdict=VERDICT_FOR[a["level"]], verdict_by="auto", quiet_until=None)


def mute(aid: str, shown: Any = None) -> dict[str, Any] | None:
    """Quiet this kind of alert for this program. Threat-list matches still come through."""
    with _lock:
        a = _alerts.get(aid)
        if a is None:
            return None
        _check_shown(a, shown)
        set_mute(mute_key(a["payload"]), True)
        return _decide(aid, state="muted", verdict="expected", verdict_by="user", quiet_until=None)


def set_mute(key: str, on: bool) -> bool:
    init()
    if not key.startswith("mute|") or len(key) > 1200:
        return False
    with _lock:
        if on == (key in _mutes):
            return True
        (_mutes.add if on else _mutes.discard)(key)
        _save_rule("mute", key, None, on)
    return True


def set_trust(exe: Any, signer: Any, file_hash: Any, on: bool) -> bool:
    init()
    item = {"exe": _low(exe)[:1000], "signer": _low(signer)[:300], "hash": _low(file_hash)[:64]}
    if not item["exe"]:
        return False
    with _lock:
        if on:
            key = trust_key(item["exe"], item["signer"], item["hash"])
            _trust[key] = item
            _save_rule("trust", key, item, True)
            for a in _alerts.values():
                if a["state"] == "active" and a["level"] == "review" and _low(a["payload"].get("exe")) == item["exe"]:
                    a.update(state="ack", verdict="expected", verdict_by="user")
                    _dirty.add(a["id"])
            save(force=True)
        else:
            for key in [k for k, t in _trust.items() if t["exe"] == item["exe"]]:
                del _trust[key]
                _save_rule("trust", key, None, False)
    return True


def rules() -> dict[str, Any]:
    init()
    with _lock:
        return {"trust": list(_trust.values()), "mute": sorted(_mutes)}


def import_rules(trust: Any, mutes: Any) -> dict[str, int]:
    """Bring over choices that older versions kept in the window."""
    done = {"trust": 0, "mute": 0}
    for t in (trust if isinstance(trust, list) else [])[:2000]:
        if isinstance(t, dict) and set_trust(t.get("exe"), t.get("signer"), t.get("hash"), True):
            done["trust"] += 1
    for m in (mutes if isinstance(mutes, list) else [])[:5000]:
        if isinstance(m, str) and set_mute(m, True):
            done["mute"] += 1
    return done
