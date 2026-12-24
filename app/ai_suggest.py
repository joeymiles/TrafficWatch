"""What AI apps suggest doing about an alert.

A suggestion is only text on the alert's card. It never runs anything: the
buttons in the window act on what Traffic Watch itself knows about the alert,
not on anything an AI app sent.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any

import ai_view
import alerts

PATH = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "ai_suggestions.json"))
ACTIONS = ("block", "end_program", "expected", "note")
MAX_PER_HOUR = 20
MAX_PER_ALERT = 3
KEEP_SEC = 21 * 86400
REASON_LEN = 300

_lock = threading.RLock()
_saved: list[dict[str, Any]] | None = None
_times: dict[str, list[float]] = {}


class Refused(Exception):
    """Why a suggestion was not taken, in words for the AI app."""


def _load() -> list[dict[str, Any]]:
    global _saved
    if _saved is None:
        try:
            with open(PATH, encoding="utf-8") as f:
                rows = json.load(f)
        except (OSError, ValueError):
            rows = []
        need = {"alert", "app_id", "app", "action", "reason", "at", "about", "dismissed"}
        _saved = [r for r in rows if isinstance(r, dict) and need <= r.keys()] if isinstance(rows, list) else []
    return _saved


def _save() -> None:
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    with open(PATH + ".tmp", "w", encoding="utf-8") as f:
        json.dump(_load(), f)
    os.replace(PATH + ".tmp", PATH)


def _about(alert: dict[str, Any]) -> list[Any]:
    """What the suggestion was about. If the alert moves on, the suggestion no longer fits."""
    p = alert["payload"]
    # A router card says in "shown" which router it is about.
    return [p.get("remote_ip"), p.get("exe"), p.get("pid"), *([alert["shown"]] if alert.get("shown") else [])]


def add(app: dict[str, Any], alert_id: Any, action: Any, reason: Any) -> None:
    now = time.time()
    alert = next((a for a in alerts.open_alerts() if ai_view.alert_id(a) == str(alert_id or "")), None)
    if alert is None:
        raise Refused("There is no open alert with that id. It may have been handled already.")
    if action not in ACTIONS:
        raise Refused("The action must be one of: " + ", ".join(ACTIONS) + ".")
    if action == "block" and not alert["can_block"]:
        raise Refused("Traffic Watch cannot block anything for this alert.")
    if action == "end_program" and not alerts.can_end(alert["payload"]):
        raise Refused("There is no program to end for this alert.")
    reason = alerts.clean_text(reason, REASON_LEN)
    if not reason:
        raise Refused("Give a reason the user can judge.")
    with _lock:
        rows = _load()
        recent = [t for t in _times.get(app["id"], []) if now - t < 3600]
        if len(recent) >= MAX_PER_HOUR:
            raise Refused("That is enough suggestions for now. Tell the user yourself.")
        same = [r for r in rows if r["alert"] == alert["id"]]
        mine = [r for r in same if r["app_id"] == app["id"]]
        if any(r["dismissed"] for r in mine):
            raise Refused("The user already dismissed your suggestion for this alert. Do not suggest again.")
        if not mine and len(same) >= MAX_PER_ALERT:
            raise Refused("This alert already has enough suggestions.")
        _times[app["id"]] = recent + [now]
        rows[:] = [r for r in rows if r not in mine and now - r["at"] < KEEP_SEC]
        rows.append({
            "alert": alert["id"], "app_id": app["id"], "app": app["name"], "action": action,
            "reason": reason, "at": now, "about": _about(alert), "dismissed": False,
        })
        _save()


def dismiss(alert_id: Any, app_id: Any) -> bool:
    with _lock:
        for r in _load():
            if r["alert"] == alert_id and r["app_id"] == app_id and not r["dismissed"]:
                r["dismissed"] = True
                _save()
                return True
    return False


def forget(app_id: Any) -> None:
    """An app that may no longer suggest leaves nothing on the screen."""
    with _lock:
        rows = _load()
        if any(r["app_id"] == app_id for r in rows):
            rows[:] = [r for r in rows if r["app_id"] != app_id]
            _save()


def shown() -> dict[str, list[dict[str, Any]]]:
    """For the window: alert id -> suggestions that still fit it."""
    with _lock:
        rows = [r for r in _load() if not r["dismissed"]]
    if not rows:
        return {}
    now_open = {a["id"]: _about(a) for a in alerts.open_alerts()}
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if now_open.get(r["alert"]) == r["about"]:
            out.setdefault(r["alert"], []).append({k: r[k] for k in ("app_id", "app", "action", "reason", "at")})
    return out
