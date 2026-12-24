"""Which AI apps may read Traffic Watch, and what each one has read or suggested.

Nothing can read until the user says yes in the window, once per AI app:
  1. the AI app asks, and gets a request id, a secret and a short code
  2. the window shows the request with the same code, and why the answer is
     "no" until the user decides
  3. after a yes, the AI app collects its own key, once
Only a hash of each key is kept. Removing an app ends its access at once.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from typing import Any

import alerts
import notify

DATA_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
PATH = os.path.join(DATA_DIR, "ai_access.json")
LOG_PATH = os.path.join(DATA_DIR, "ai_access_log.jsonl")
LOG_KEEP = 2000

ASK_TTL_SEC = 600  # a request the user does not answer goes away
CLAIM_TTL_SEC = 600  # a yes that the AI app never collects goes away
REFUSED_SEC = 24 * 3600  # after a no, the same app is not shown again for a day
MAX_WAITING = 3
MAX_APPS = 20

_lock = threading.RLock()
_waiting: dict[str, dict[str, Any]] = {}  # request id -> request
_refused: dict[str, float] = {}  # app name -> until
_apps: dict[str, dict[str, Any]] | None = None
_log: deque[dict[str, Any]] | None = None
_unsaved_log = 0


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def app_name(value: Any) -> str:
    """What an AI app calls itself. It is a claim, so keep it short and plain."""
    name = re.sub(r"[^A-Za-z0-9 ._()+-]", "", alerts.clean_text(value, 40)).strip()
    return name or "An AI app"


def _load() -> dict[str, dict[str, Any]]:
    global _apps
    if _apps is None:
        try:
            with open(PATH, encoding="utf-8") as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = {}
        rows = saved.get("apps") if isinstance(saved, dict) else None
        _apps = {
            k: {"name": app_name(v.get("name")), "key": str(v.get("key") or ""), "since": v.get("since"),
                "last": v.get("last"), "suggest": v.get("suggest") is True}
            for k, v in (rows if isinstance(rows, dict) else {}).items()
            if isinstance(v, dict) and re.fullmatch(r"[0-9a-f]{64}", str(v.get("key") or ""))
        }
    return _apps


def _save() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(PATH + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"apps": _load()}, f)
    os.replace(PATH + ".tmp", PATH)


def _tidy(now: float) -> None:
    for rid in [r for r, w in _waiting.items() if w["until"] <= now]:
        del _waiting[rid]
    for name in [n for n, until in _refused.items() if until <= now]:
        del _refused[name]


def ask(name: Any) -> dict[str, Any]:
    """An AI app asks to read. Never answers yes by itself."""
    name = app_name(name)
    now = time.time()
    with _lock:
        _tidy(now)
        if name in _refused:
            return {"state": "refused"}
        if len(_waiting) >= MAX_WAITING:
            return {"state": "busy"}
        # A new request from the same app replaces the old one, whose secret may be lost.
        shown = False
        for rid in [r for r, w in _waiting.items() if w["name"] == name and w["state"] == "asked"]:
            shown = True
            del _waiting[rid]
        rid, secret = secrets.token_hex(8), secrets.token_urlsafe(32)
        code = f"{secrets.randbelow(10000):04d}"
        _waiting[rid] = {
            "name": name, "secret": _hash(secret), "code": code, "state": "asked", "at": now,
            "until": now + ASK_TTL_SEC,
        }
    if not shown:
        threading.Thread(
            target=notify.send,
            args=("Traffic Watch: an AI app asks to read", f"{name} asks to read Traffic Watch. Open it to say yes or no."),
            name="tw-ai-ask", daemon=True,
        ).start()
    return {"state": "asked", "id": rid, "secret": secret, "code": code}


def claim(rid: Any, secret: Any) -> dict[str, Any]:
    """The AI app asks for the answer. After a yes it gets its key, once."""
    now = time.time()
    with _lock:
        _tidy(now)
        w = _waiting.get(str(rid))
        if not w or not hmac.compare_digest(w["secret"], _hash(str(secret))):
            return {"state": "gone"}
        if w["state"] == "asked":
            return {"state": "asked", "code": w["code"]}
        del _waiting[str(rid)]
        if w["state"] != "allowed":
            return {"state": "refused"}
        key = secrets.token_urlsafe(32)
        apps = _load()
        apps[secrets.token_hex(6)] = {"name": w["name"], "key": _hash(key), "since": now, "last": None,
                                         "suggest": True}  # the request card says so
        _save()
    return {"state": "allowed", "key": key}


def answer(rid: Any, yes: bool) -> bool:
    """The user's answer, from the window only."""
    now = time.time()
    with _lock:
        _tidy(now)
        w = _waiting.get(str(rid))
        if not w or w["state"] != "asked":
            return False
        if yes and len(_load()) >= MAX_APPS:
            return False
        w["state"] = "allowed" if yes else "refused"
        w["until"] = now + CLAIM_TTL_SEC
        if not yes:
            _refused[w["name"]] = now + REFUSED_SEC
        return True


def forgive(name: Any) -> bool:
    """Take back a no, so the app may ask again."""
    with _lock:
        return _refused.pop(str(name), None) is not None


def refused() -> list[str]:
    with _lock:
        _tidy(time.time())
        return sorted(_refused)


def remove(app_id: Any) -> bool:
    with _lock:
        w = _waiting.get(str(app_id))
        if w and w["state"] == "allowed":  # said yes, but the key was not collected yet
            del _waiting[str(app_id)]
            return True
        if _load().pop(str(app_id), None) is None:
            return False
        _save()
        return True


def set_suggest(app_id: Any, on: bool) -> bool:
    with _lock:
        a = _load().get(str(app_id))
        if a is None:
            return False
        a["suggest"] = on
        _save()
        return True


def check(key: str | None) -> dict[str, Any] | None:
    """The app this key belongs to, or None."""
    if not key or len(key) > 200:
        return None
    want = _hash(key)
    with _lock:
        for app_id, a in _load().items():
            if hmac.compare_digest(a["key"], want):
                return {"id": app_id, "name": a["name"], "suggest": a["suggest"]}
    return None


def waiting() -> list[dict[str, Any]]:
    """Requests that need the user's answer, for the window."""
    with _lock:
        _tidy(time.time())
        return [
            {"id": rid, "name": w["name"], "code": w["code"], "at": w["at"]}
            for rid, w in _waiting.items() if w["state"] == "asked"
        ]


def apps() -> list[dict[str, Any]]:
    """Everyone with a yes, also an app that has not collected its key yet."""
    with _lock:
        _tidy(time.time())
        return [
            {"id": k, "name": a["name"], "since": a["since"], "last": a["last"], "suggest": a["suggest"]}
            for k, a in sorted(_load().items(), key=lambda kv: kv[1]["since"] or 0)
        ] + [
            {"id": rid, "name": w["name"], "since": w["at"], "last": None, "suggest": True}
            for rid, w in _waiting.items() if w["state"] == "allowed"
        ]


# --- What was read --------------------------------------------------------

def _load_log() -> deque[dict[str, Any]]:
    global _log
    if _log is None:
        _log = deque(maxlen=LOG_KEEP)
        try:
            with open(LOG_PATH, encoding="utf-8") as f:
                for line in f:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(row, dict):
                        _log.append(row)
        except OSError:
            pass
    return _log


def record(app: dict[str, Any], what: str) -> None:
    """Written down before the data leaves. If that fails, nothing leaves."""
    global _unsaved_log
    now = time.time()
    row = {"at": round(now, 1), "app": app["name"], "what": what}
    with _lock:
        log = _load_log()
        log.append(row)
        os.makedirs(DATA_DIR, exist_ok=True)
        _unsaved_log += 1
        if _unsaved_log > LOG_KEEP:  # keep the file from growing without end
            with open(LOG_PATH + ".tmp", "w", encoding="utf-8") as f:
                f.writelines(json.dumps(r) + "\n" for r in log)
            os.replace(LOG_PATH + ".tmp", LOG_PATH)
            _unsaved_log = 0
        else:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")
        a = _load().get(app["id"])
        if a is not None:
            stale = not a["last"] or now - a["last"] > 60
            a["last"] = now
            if stale:
                _save()


def log(limit: int = 100) -> list[dict[str, Any]]:
    """Newest first."""
    with _lock:
        return list(_load_log())[-limit:][::-1]
