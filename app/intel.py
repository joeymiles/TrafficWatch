"""Threat-intel list cache + matcher (Phase B).

Fetches well-known free IP/domain lists into data/intel/, matches remote
endpoints, never crashes the app on network failure (falls back to cache).

Refresh: first boot (background) + every 12h, or POST /api/intel/refresh.
abuse.ch closed its keyless ThreatFox and URLhaus downloads on 2026-10-21. Those
two lists now use the documented abuse.ch APIs with the user's own free key,
sent only in a request header to abuse.ch and never logged or returned.
A list that stops updating is reported as old, and after EXPIRE_AFTER_SEC it no
longer matches: addresses change hands, so old entries accuse the wrong party.
VirusTotal: stub only — vt_enabled = False (no hash upload / query until owner GO).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import ssl
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener, urlopen

import certifi

import threat_names

# --- VirusTotal stub (Phase B) ----------------------------------------------
# VT upload/query blocked until owner GO. Do not set True or call VT APIs.
vt_enabled = False

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.normpath(os.path.join(ROOT, "..", "data"))
INTEL_DIR = os.path.join(DATA_DIR, "intel")
ABUSECH_KEY_PATH = os.path.join(DATA_DIR, "abusech.key")
ABUSECH_KEY_ENV = "ABUSECH_AUTH_KEY"
META_PATH = os.path.join(INTEL_DIR, "meta.json")

REFRESH_INTERVAL_SEC = 12 * 3600  # conservative; do not hammer third parties
RETRY_AFTER_FAILURE_SEC = 30 * 60
STALE_AFTER_SEC = 3 * 24 * 3600
EXPIRE_AFTER_SEC = 30 * 24 * 3600
DEFAULT_MAX_BYTES = 30_000_000
THREATFOX_MIN_CONFIDENCE = 75
FETCH_TIMEOUT = 25
USER_AGENT = "Mozilla/5.0"

# Sources: free plain-text lists suitable for local matching.
# License notes live in NOTES.md (Spamhaus DROP = spam blocking / personal local use).
SOURCES: list[dict[str, Any]] = [
    {
        "id": "feodo_ip",
        "name": "abuse.ch Feodo Tracker IP blocklist",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "kind": "feodo_json",
        "severity": "high",
        "attribution": "https://feodotracker.abuse.ch/ — CC0 / free for non-commercial",
    },
    {
        "id": "feodo_recommended",
        "name": "abuse.ch Feodo Tracker IP (recommended)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        "kind": "ip_lines",
        "severity": "high",
        "attribution": "https://feodotracker.abuse.ch/ — recommended C2 list; SSLBL IP list deprecated 2025-01-03 so not used",
    },
    {
        "id": "urlhaus_hosts",
        "name": "abuse.ch URLhaus recent malware hosts",
        "url": "https://urlhaus-api.abuse.ch/v1/urls/recent/",
        "kind": "urlhaus_api",
        "needs_key": True,
        "severity": "high",
        "attribution": "https://urlhaus.abuse.ch/ - free abuse.ch key; fair use",
    },
    {
        "id": "spamhaus_drop",
        "name": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "kind": "cidr_lines",
        "severity": "medium",
        "attribution": "https://www.spamhaus.org/drop/ — DROP for spam blocking; personal/local use only",
    },
    {
        "id": "threatfox_ip",
        "name": "abuse.ch ThreatFox recent servers",
        "url": "https://threatfox-api.abuse.ch/api/v1/",
        "kind": "threatfox_api",
        "needs_key": True,
        "severity": "high",
        "attribution": "https://threatfox.abuse.ch/ - free abuse.ch key; fair use",
    },
    {
        "id": "tor_exits",
        "name": "Tor Project bulk exit list",
        "url": "https://check.torproject.org/torbulkexitlist",
        "kind": "ip_lines",
        "severity": "medium",
        "attribution": "https://check.torproject.org/torbulkexitlist - Tor Project exit relays; personal/local use",
        "max_bytes": 2000000,
    },
    {
        "id": "spamhaus_dropv6",
        "name": "Spamhaus DROPv6",
        "url": "https://www.spamhaus.org/drop/dropv6.txt",
        "kind": "cidr_lines",
        "severity": "medium",
        "attribution": "https://www.spamhaus.org/drop/ - DROPv6 IPv6; personal/local use only",
        "max_bytes": 2000000,
    },
]

_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b"
)
_CIDR_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)/(?:3[0-2]|[12]?\d)\b"
)
_HOST_RE = re.compile(
    r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([A-Za-z0-9_.\-]+)\s*$",
    re.IGNORECASE,
)

_KEY_RE = re.compile(r"[A-Za-z0-9_-]{16,128}")
_PUBLISHED_RE = re.compile(r"Last updated:\s*(\d{4}-\d{2}-\d{2})")

_lock = threading.RLock()
_ips: set[str] = set()
_cidrs: list = []  # IPv4Network | IPv6Network
_domains: set[str] = set()  # lowercased hostnames
_by_source: dict[str, dict[str, object]] = {}  # "facts": address or name -> what the list says about it
_source_status: dict[str, dict[str, Any]] = {}
_last_refresh_ok: float | None = None
_last_refresh_attempt: float | None = None
_refreshing = False
_started = False
_tls: ssl.SSLContext | None = None


def _ensure_dir() -> None:
    try:
        os.makedirs(INTEL_DIR, exist_ok=True)
    except OSError:
        pass


def _cache_path(source_id: str) -> str:
    return os.path.join(INTEL_DIR, f"{source_id}.txt")


def abusech_key() -> str | None:
    """The user's own key from ABUSECH_AUTH_KEY or data/abusech.key. Never log it."""
    key = (os.environ.get(ABUSECH_KEY_ENV) or "").strip()
    if not key:
        try:
            with open(ABUSECH_KEY_PATH, "r", encoding="ascii") as f:
                key = f.read(300).strip()
        except (OSError, UnicodeDecodeError):
            return None
    return key if _KEY_RE.fullmatch(key) else None


def save_abusech_key(key: str) -> bool:
    """Store the key for this user only. False when it does not look like a key."""
    key = key.strip()
    if not _KEY_RE.fullmatch(key):
        return False
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = ABUSECH_KEY_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
        f.write(key)
    os.replace(tmp, ABUSECH_KEY_PATH)
    return True


def remove_abusech_key() -> None:
    try:
        os.remove(ABUSECH_KEY_PATH)
    except FileNotFoundError:
        pass


def _load_meta() -> dict[str, Any]:
    try:
        with open(META_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_meta(meta: dict[str, Any]) -> None:
    _ensure_dir()
    try:
        tmp = META_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        os.replace(tmp, META_PATH)
    except OSError:
        pass


def _read_capped(resp: Any, limit: int) -> tuple[str | None, str | None]:
    raw = resp.read(limit + 1)
    if len(raw) > limit:
        return None, f"skipped oversized (over {limit} bytes)"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace"), None


def _tls_context() -> ssl.SSLContext:
    """Full certificate checks against this computer's roots plus certifi's.

    Windows fetches some roots only when its own programs ask for them, so
    Python cannot see them. URLhaus's issuer (SwissSign) is one of those.
    """
    global _tls
    if _tls is None:
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cafile=certifi.where())
        _tls = ctx
    return _tls


def _url_error(e: URLError) -> str:
    if isinstance(e.reason, ssl.SSLCertVerificationError):
        return "could not verify the site's security certificate"
    return f"URL error: {e.reason}"


def _fetch_text(url: str, limit: int = DEFAULT_MAX_BYTES) -> tuple[str | None, str | None]:
    """Return (text, error). Never raises."""
    try:
        req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain,*/*"})
        with urlopen(req, timeout=FETCH_TIMEOUT, context=_tls_context()) as resp:
            return _read_capped(resp, limit)
    except HTTPError as e:
        return None, f"HTTP {e.code}"
    except URLError as e:
        return None, _url_error(e)
    except Exception as e:
        return None, str(e)


class _NoRedirect(HTTPRedirectHandler):
    """A redirect would carry the key to another address, so refuse it."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _open_keyed(req: Request) -> Any:
    return build_opener(_NoRedirect, HTTPSHandler(context=_tls_context())).open(req, timeout=FETCH_TIMEOUT)


def _fetch_keyed(src: dict[str, Any], key: str) -> tuple[str | None, str | None]:
    """Ask an abuse.ch API for one list. Returns (compact JSON, error); never raises."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", "Auth-Key": key}
    body = None
    if src["kind"] == "threatfox_api":
        body = json.dumps({"query": "get_iocs", "days": 7}).encode("ascii")
        headers["Content-Type"] = "application/json"
    try:
        with _open_keyed(Request(src["url"], data=body, headers=headers)) as resp:
            text, err = _read_capped(resp, DEFAULT_MAX_BYTES)
        if text is None:
            return None, err
        reply = json.loads(text)
        if not isinstance(reply, dict):
            return None, "abuse.ch sent an unexpected reply"
        state = str(reply.get("query_status") or "")
        if state != "ok" and not state.startswith("no_result"):
            return None, "abuse.ch could not answer the request"
        pick = _threatfox_rows if src["kind"] == "threatfox_api" else _urlhaus_rows
        return json.dumps(pick(reply)), None
    except HTTPError as e:
        if e.code in (401, 403):
            return None, "abuse.ch did not accept the key"
        return None, f"HTTP {e.code}"
    except URLError as e:
        return None, _url_error(e)
    except ValueError:
        return None, "abuse.ch sent an unreadable reply"
    except Exception as e:
        return None, type(e).__name__


def _reply_rows(reply: dict[str, Any], field: str) -> list[dict[str, Any]]:
    rows = reply.get(field)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _public_ip(value: str) -> str | None:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return None
    return None if _is_private(value) else value


def _malware_name(value: Any) -> str:
    """A malware name with nothing in it but plain letters, digits and simple marks."""
    name = " ".join(re.sub(r"[^A-Za-z0-9 ._()+-]", " ", str(value or "")[:80]).split())[:40].strip()
    return name if threat_names.is_named(name) else ""


def _threatfox_rows(reply: dict[str, Any]) -> list[dict[str, Any]]:
    """Confident ip:port entries only; low-confidence reports cause false alarms."""
    out: list[dict[str, Any]] = []
    for row in _reply_rows(reply, "data"):
        if row.get("ioc_type") != "ip:port":
            continue
        try:
            confidence = int(row.get("confidence_level") or 0)
        except (TypeError, ValueError):
            continue
        host, _, port = str(row.get("ioc") or "").rpartition(":")
        ip = _public_ip(host.strip("[]"))
        if ip and confidence >= THREATFOX_MIN_CONFIDENCE:
            out.append(
                {
                    "ip": ip,
                    "port": port,
                    "malware": _malware_name(row.get("malware_printable")),
                    "confidence": confidence,
                    "spreads": row.get("threat_type") == "payload_delivery",
                }
            )
    return out


def _urlhaus_rows(reply: dict[str, Any]) -> list[dict[str, Any]]:
    """Hosts still serving malware.

    Malware is often parked on ordinary sites such as code or file sharing
    services. A name counts only when a second blocklist also calls the whole
    domain bad and Spamhaus does not mark it as an abused legitimate site.
    """
    out: list[dict[str, Any]] = []
    for row in _reply_rows(reply, "urls"):
        if row.get("url_status") != "online":
            continue
        # Anyone can add a tag, so only one that is the name of known malware counts.
        tags = row.get("tags") if isinstance(row.get("tags"), list) else []
        malware = next((_malware_name(t) for t in tags if threat_names.lookup(t)), "")
        host = str(row.get("host") or "").lower().strip("[]").rstrip(".")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if _public_ip(host):
                out.append({"ip": host, "malware": malware})
            continue
        lists = row.get("blacklists")
        lists = lists if isinstance(lists, dict) else {}
        dbl = str(lists.get("spamhaus_dbl") or "")
        listed = dbl.endswith("_domain") or lists.get("surbl") == "listed"
        if "." in host and listed and not dbl.startswith("abused"):
            out.append({"domain": host, "malware": malware})
    return out


_IPV6_CIDR_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}/(?:12[0-8]|1[01]\d|[1-9]?\d)\b"
)
_IPV6_ADDR_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b"
)

def _parse_source(kind: str, text: str) -> tuple[set[str], list[str], set[str]]:
    """Return (ips, cidr_strs, domains)."""
    ips: set[str] = set()
    cidrs: list[str] = []
    domains: set[str] = set()
    if kind in ("threatfox_api", "urlhaus_api"):
        for row in json.loads(text):
            if row.get("ip"):
                ips.add(row["ip"])
            if row.get("domain"):
                domains.add(row["domain"])
        return ips, cidrs, domains
    if kind == "feodo_json" and text.lstrip().startswith("["):
        for row in json.loads(text):
            if isinstance(row, dict) and _public_ip(str(row.get("ip_address") or "")):
                ips.add(row["ip_address"])
        return ips, cidrs, domains
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        # DROP format: "1.2.3.0/24 ; SBL..."
        if ";" in s and kind == "cidr_lines":
            s = s.split(";", 1)[0].strip()
        if kind == "hosts":
            m = _HOST_RE.match(s)
            if m:
                host = m.group(1).lower().rstrip(".")
                if host and host not in ("localhost", "local"):
                    domains.add(host)
                    # also try extracting embedded IPs rarely present
                continue
            # fallback: bare domain lines
            if " " not in s and "/" not in s and _IP_RE.fullmatch(s) is None:
                if "." in s and not s.startswith("#"):
                    domains.add(s.lower().rstrip("."))
            continue
        if kind == "cidr_lines":
            m = _CIDR_RE.search(s)
            if m:
                cidrs.append(m.group(0))
                continue
            m6 = _IPV6_CIDR_RE.search(s)
            if m6:
                cidrs.append(m6.group(0))
                continue
            m2 = _IP_RE.search(s)
            if m2:
                ips.add(m2.group(0))
                continue
            m6a = _IPV6_ADDR_RE.search(s)
            if m6a and ":" in m6a.group(0):
                ips.add(m6a.group(0))
            continue
        # ip_lines (and default)
        for m in _IP_RE.finditer(s):
            ips.add(m.group(0))
        for m in _CIDR_RE.finditer(s):
            cidrs.append(m.group(0))
        for m in _IPV6_CIDR_RE.finditer(s):
            cidrs.append(m.group(0))
        for m in _IPV6_ADDR_RE.finditer(s):
            if ":" in m.group(0) and "/" not in m.group(0):
                ips.add(m.group(0))
    return ips, cidrs, domains


def _facts(kind: str, text: str) -> dict[str, list[dict[str, Any]]]:
    """What a list says about each address: malware, confidence and port."""
    out: dict[str, list[dict[str, Any]]] = {}
    if kind not in ("threatfox_api", "urlhaus_api") and not (kind == "feodo_json" and text.lstrip().startswith("[")):
        return out
    for row in json.loads(text):
        if not isinstance(row, dict):
            continue
        where = row.get("ip") or row.get("domain") or row.get("ip_address")
        port = str(row.get("port") or "")
        if where:
            out.setdefault(str(where), []).append({
                "malware": _malware_name(row.get("malware")),
                "confidence": row.get("confidence") if isinstance(row.get("confidence"), int) else None,
                "port": int(port) if port.isdecimal() else None,
                "spreads": row.get("spreads") is True,
            })
    return out


def _age_state(st: dict[str, Any], now: float) -> str:
    """ok, stale (old, still used), expired (too old to use), needs_key or missing."""
    if not st.get("cached"):
        return "needs_key" if st.get("needs_key") else "missing"
    fetched = st.get("fetched_at") or st.get("mtime") or 0
    age = now - float(fetched)
    if age > EXPIRE_AFTER_SEC:
        return "needs_key" if st.get("needs_key") else "expired"
    return "stale" if age > STALE_AFTER_SEC else "ok"


def lists_needing_attention() -> int:
    """How many lists are old, expired or missing. A key not yet added is not counted."""
    now = time.time()
    with _lock:
        rows = list(_source_status.values())
    return sum(_age_state(st, now) in ("stale", "expired", "missing") for st in rows)


def _rebuild_indexes() -> None:
    """Load all cached source files into memory sets (per-source + merged)."""
    global _ips, _cidrs, _domains, _by_source
    ips: set[str] = set()
    cidr_nets: list = []  # IPv4Network | IPv6Network
    domains: set[str] = set()
    by_source: dict[str, dict[str, object]] = {}
    meta = _load_meta()
    sources_meta = meta.get("sources") or {}
    has_key = abusech_key() is not None

    for src in SOURCES:
        sid = src["id"]
        path = _cache_path(sid)
        st: dict[str, Any] = {
            "id": sid,
            "name": src["name"],
            "url": src["url"],
            "severity": src["severity"],
            "needs_key": bool(src.get("needs_key")) and not has_key,
            "cached": False,
            "fetched_at": None,
            "published": None,
            "count_ips": 0,
            "count_cidrs": 0,
            "count_domains": 0,
            "error": None,
        }
        entry_ips: set[str] = set()
        entry_cidrs: list = []  # IPv4Network | IPv6Network
        entry_domains: set[str] = set()
        facts: dict[str, list[dict[str, Any]]] = {}
        if not os.path.isfile(path):
            prev = sources_meta.get(sid) or {}
            st["error"] = prev.get("error") or "no cache yet"
            _source_status[sid] = st
            by_source[sid] = {"ips": entry_ips, "cidrs": entry_cidrs, "domains": entry_domains, "severity": src["severity"]}
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text_body = f.read()
            pip, pcidrs, pdom = _parse_source(src["kind"], text_body)
            entry_ips = set(pip)
            entry_domains = set(pdom)
            facts = _facts(src["kind"], text_body)
            for c in pcidrs:
                try:
                    entry_cidrs.append(ipaddress.ip_network(c, strict=False))
                except ValueError:
                    continue
            m = _PUBLISHED_RE.search(text_body[:2000])
            st["published"] = m.group(1) if m else None
            if src["kind"] == "feodo_json" and facts:
                st["published"] = max(str(r.get("last_online") or "")[:10] for r in json.loads(text_body)) or None
            ips |= entry_ips
            domains |= entry_domains
            cidr_nets.extend(entry_cidrs)
            st["cached"] = True
            st["count_ips"] = len(entry_ips)
            st["count_cidrs"] = len(entry_cidrs)
            st["count_domains"] = len(entry_domains)
            prev = sources_meta.get(sid) or {}
            st["fetched_at"] = prev.get("fetched_at")
            st["error"] = prev.get("error")
            try:
                st["mtime"] = os.path.getmtime(path)
            except OSError:
                pass
        except Exception as e:
            st["error"] = str(e)
        _source_status[sid] = st
        by_source[sid] = {
            "ips": entry_ips,
            "cidrs": entry_cidrs,
            "domains": entry_domains,
            "facts": facts,
            "severity": src["severity"],
            "fetched_at": st.get("fetched_at") or st.get("mtime"),
        }

    with _lock:
        _ips = ips
        _cidrs = cidr_nets
        _domains = domains
        _by_source = by_source



def refresh(*, force: bool = False) -> dict[str, Any]:
    """Fetch all sources; on failure keep previous cache. Never raises."""
    global _refreshing, _last_refresh_ok, _last_refresh_attempt
    with _lock:
        if _refreshing:
            return status()
        _refreshing = True
    _ensure_dir()
    _last_refresh_attempt = time.time()
    meta = _load_meta()
    sources_meta: dict[str, Any] = dict(meta.get("sources") or {})
    any_ok = False
    key = abusech_key()
    results: dict[str, Any] = {}

    try:
        for src in SOURCES:
            sid = src["id"]
            if src.get("needs_key"):
                text, err = _fetch_keyed(src, key) if key else (None, "needs a free abuse.ch key")
            else:
                text, err = _fetch_text(src["url"], int(src.get("max_bytes") or DEFAULT_MAX_BYTES))
            entry: dict[str, Any] = {
                "id": sid,
                "name": src["name"],
                "url": src["url"],
                "ok": False,
                "error": err,
                "fetched_at": None,
            }
            if text is not None and len(text) > 0:
                path = _cache_path(sid)
                try:
                    tmp = path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        f.write(text)
                    os.replace(tmp, path)
                    entry["ok"] = True
                    entry["error"] = None
                    entry["fetched_at"] = time.time()
                    entry["bytes"] = len(text.encode("utf-8", errors="replace"))
                    any_ok = True
                    sources_meta[sid] = {
                        "fetched_at": entry["fetched_at"],
                        "error": None,
                        "url": src["url"],
                        "name": src["name"],
                    }
                except OSError as e:
                    entry["error"] = f"write failed: {e}"
                    sources_meta[sid] = {
                        **(sources_meta.get(sid) or {}),
                        "error": entry["error"],
                    }
            else:
                # keep last cache; record error
                sources_meta[sid] = {
                    **(sources_meta.get(sid) or {}),
                    "error": err or "empty response",
                    "last_attempt": time.time(),
                }
            results[sid] = entry

        meta["sources"] = sources_meta
        meta["last_refresh_attempt"] = _last_refresh_attempt
        if any_ok:
            _last_refresh_ok = time.time()
            meta["last_refresh_ok"] = _last_refresh_ok
        _save_meta(meta)
        _rebuild_indexes()
    finally:
        with _lock:
            _refreshing = False

    if abusech_key() not in (None, key):
        return refresh(force=force)  # a key saved during this run has not been used yet

    out = status()
    out["results"] = results
    out["forced"] = force
    return out


def status() -> dict[str, Any]:
    now = time.time()
    with _lock:
        has_key = abusech_key() is not None
        for st in _source_status.values():
            if has_key:
                st["needs_key"] = False
            st["state"] = _age_state(st, now)
        return {
            "ok": True,
            "vt_enabled": vt_enabled,
            "dir": INTEL_DIR,
            "last_refresh_ok": _last_refresh_ok,
            "last_refresh_attempt": _last_refresh_attempt,
            "refreshing": _refreshing,
            "key_set": abusech_key() is not None,
            "key_from_env": bool((os.environ.get(ABUSECH_KEY_ENV) or "").strip()),
            "interval_hours": REFRESH_INTERVAL_SEC / 3600,
            "counts": {
                "ips": len(_ips),
                "cidrs": len(_cidrs),
                "domains": len(_domains),
            },
            "sources": list(_source_status.values()) or [
                {
                    "id": s["id"],
                    "name": s["name"],
                    "url": s["url"],
                    "severity": s["severity"],
                    "cached": False,
                }
                for s in SOURCES
            ],
            "attribution": [s["attribution"] for s in SOURCES],
        }


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
        return bool(
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_unspecified
            or addr.is_multicast
            or addr.is_reserved
        )
    except ValueError:
        return True


def match(
    ip: str | None,
    hostname: str | None = None,
    domains: list[str] | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    """Match remote IP/hostname/dns_queries against loaded lists. Never flags private IPs.

    ThreatFox reports one port of an address. Many sites can share an address, so
    a connection to another port of it is a weaker sign than one to that port.
    alerts.py looks for anything else that is wrong before it interrupts for one.

    Note: IP/CIDR lists support IPv4 and IPv6 (DROPv6). Domain lists match hostname
    and any attached dns_queries names.
    """
    empty = {"hit": False, "lists": [], "severity": None}
    extra = [d for d in (domains or []) if d]
    if not ip and not hostname and not extra:
        return empty
    lists: list[str] = []
    severities: list[str] = []
    said: list[dict[str, Any]] = []  # what the lists say about this address or name

    now = time.time()
    with _lock:
        by_source = {
            sid: bucket
            for sid, bucket in _by_source.items()
            if now - float(bucket.get("fetched_at") or 0) <= EXPIRE_AFTER_SEC  # type: ignore[arg-type]
        }

    if ip and not _is_private(ip):
        clean = ip.split("%")[0]
        try:
            addr = ipaddress.ip_address(clean)
        except ValueError:
            addr = None
        for sid, bucket in by_source.items():
            hit = False
            if clean in bucket.get("ips", set()):  # type: ignore[arg-type]
                hit = True
            elif addr is not None:
                for net in bucket.get("cidrs", []):  # type: ignore[assignment]
                    try:
                        if addr in net:
                            hit = True
                            break
                    except Exception:
                        continue
            if hit:
                lists.append(sid)
                severity = str(bucket.get("severity") or "high")
                facts = (bucket.get("facts") or {}).get(clean) or []  # type: ignore[attr-defined]
                if sid == "threatfox_ip" and facts and port is not None:
                    same = [f for f in facts if f["port"] in (port, None)]
                    if not same:
                        severity = "medium"
                    ports = sorted({f["port"] for f in facts if f["port"]})[:20]
                    facts = [{**f, "port_match": bool(same), "listed_ports": ports} for f in same or facts]
                said += [{**f, "list": sid} for f in facts]
                severities.append(severity)

    names_to_check: list[str] = []
    if hostname:
        h0 = hostname.lower().rstrip(".")
        if h0:
            names_to_check.append(h0)
    for d in extra:
        dn = str(d).lower().rstrip(".")
        if dn and dn not in names_to_check:
            names_to_check.append(dn)

    for host in names_to_check:
        for sid, bucket in by_source.items():
            domain_set = bucket.get("domains") or set()
            hit_dom = ""
            if host in domain_set:  # type: ignore[operator]
                hit_dom = host
            else:
                parts = host.split(".")
                for i in range(len(parts) - 1):
                    suffix = ".".join(parts[i:])
                    if suffix in domain_set:  # type: ignore[operator]
                        hit_dom = suffix
                        break
            if hit_dom:
                said += [{**f, "list": sid} for f in (bucket.get("facts") or {}).get(hit_dom) or []]  # type: ignore[attr-defined]
                if sid not in lists:
                    lists.append(sid)
                severities.append(str(bucket.get("severity") or "high"))

    if not lists:
        return empty
    sev = "high" if "high" in severities else ("medium" if "medium" in severities else "low")
    out: dict[str, Any] = {"hit": True, "lists": sorted(set(lists)), "severity": sev}
    if said:
        best = max(said, key=lambda f: (f.get("port_match") is not False, bool(f["malware"]), f["confidence"] or 0))
        out.update({
            "malware": best["malware"] or None,
            "confidence": best["confidence"],
            "said_by": best["list"],
            "spreads": best["spreads"],
            "listed_port": best["port"],
            # False only when no list with its own port agrees with this connection.
            "port_match": best.get("port_match", True),
            "listed_ports": best.get("listed_ports") or [],
        })
    return out



def _ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def attach_intel(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for r in rows:
        rip = r.get("remote_ip")
        if r.get("private_remote") or not rip:
            r["intel"] = {"hit": False, "lists": [], "severity": None}
            continue
        r["intel"] = match(rip, r.get("hostname"), domains=list(r.get("dns_queries") or []), port=r.get("remote_port"))
    return rows


def _refresh_due(now: float) -> bool:
    """Every 12h, and no more than one try per half hour while offline."""
    if now - (_last_refresh_ok or 0.0) < REFRESH_INTERVAL_SEC:
        return False
    return now - (_last_refresh_attempt or 0.0) >= RETRY_AFTER_FAILURE_SEC


def _maybe_periodic_refresh() -> None:
    while True:
        time.sleep(60)
        try:
            if _refresh_due(time.time()):
                refresh(force=False)
        except Exception:
            pass


def start_background() -> None:
    """Lazy start: load cache immediately, fetch in background (non-blocking)."""
    global _started, _last_refresh_ok
    if _started:
        return
    _started = True
    _ensure_dir()
    meta = _load_meta()
    _last_refresh_ok = meta.get("last_refresh_ok")
    _rebuild_indexes()

    def _boot():
        try:
            # Always attempt a refresh on first boot if never succeeded, else if stale
            need = True
            if _last_refresh_ok and (time.time() - float(_last_refresh_ok)) < REFRESH_INTERVAL_SEC:
                need = False
            # If we have no cache at all, always fetch
            if not any(os.path.isfile(_cache_path(s["id"])) for s in SOURCES):
                need = True
            if need:
                refresh(force=False)
        except Exception:
            pass

    threading.Thread(target=_boot, name="tw-intel-boot", daemon=True).start()
    threading.Thread(target=_maybe_periodic_refresh, name="tw-intel-periodic", daemon=True).start()
