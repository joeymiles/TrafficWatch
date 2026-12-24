"""Explains a malware name: what MITRE ATT&CK calls it, and which groups are linked to it.

The catalog ships with the app (app/catalog). A group is always reported as a
link, never as the one responsible: the same malware is shared, sold and copied.
Nothing here ever changes an alert level.
"""
from __future__ import annotations

import functools
import json
import os
import re
from typing import Any

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "catalog")
MANY = 5  # more linked groups than this point to nobody in particular


def squash(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


@functools.lru_cache(maxsize=1)
def _catalog() -> dict[str, Any]:
    try:
        with open(os.path.join(FOLDER, "threats.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as exc:
        print(f"  Threat names: could not read the catalog: {type(exc).__name__}", flush=True)
        return {"names": {}, "software": {}, "groups": {}}


def is_named(malware: Any) -> bool:
    """False for the placeholders that threat lists use, such as 'Unknown malware'."""
    word = squash(malware)
    return bool(word) and not word.startswith("unknown") and word not in ("malware", "botnet", "na", "none")


def lookup(malware: Any) -> dict[str, Any] | None:
    """The ATT&CK entry for a malware name, or None when it has no certain match."""
    if not is_named(malware):
        return None
    cat, word = _catalog(), squash(malware)
    sid = cat["names"].get(word)
    if sid is None and word.endswith("rat"):  # "Nanocore RAT" is NanoCore
        sid = cat["names"].get(word[:-3])
    if sid is None:
        return None
    entry = cat["software"][sid]
    groups = [cat["groups"][g] for g in entry["groups"] if g in cat["groups"]]
    return {
        "id": sid, "name": entry["name"], "url": f"https://attack.mitre.org/software/{sid}/",
        "groups": groups,
    }


def groups_sentence(entry: dict[str, Any]) -> str | None:
    """Which groups are linked to this malware, in words that do not accuse anyone."""
    groups = entry["groups"]
    if not groups:
        return None
    if len(groups) > MANY:
        return f"Used by at least {len(groups)} known groups, so it does not point to any one of them."
    names = [g["name"] + (f" (also called {g['also'][0]})" if g["also"] else "") for g in groups]
    listed = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return f"Known to be used by {listed}. This does not prove who is behind this address."
