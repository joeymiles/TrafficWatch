"""Recognises programs that let someone control this computer from somewhere else.

The names come from the LOLRMM catalog (app/catalog). These are ordinary
products that scammers and attackers also use, so a match asks "did you install
this?". It never interrupts, and never adds up with other signs.
"""
from __future__ import annotations

import fnmatch
import functools
import json
import os
import re
from typing import Any

import threat_names
import unix_sockets


@functools.lru_cache(maxsize=1)
def _files() -> tuple[dict[str, str], list[tuple[str, str]]]:
    try:
        with open(os.path.join(threat_names.FOLDER, "remote_tools.json"), encoding="utf-8") as f:
            files = json.load(f)["files"]
    except (OSError, ValueError, KeyError) as exc:
        print(f"  Remote-control tools: could not read the catalog: {type(exc).__name__}", flush=True)
        return {}, []
    return (
        {k: v for k, v in files.items() if "*" not in k},
        [(k, v) for k, v in files.items() if "*" in k],
    )


@functools.lru_cache(maxsize=2000)
def tool_for(file_name: str) -> str | None:
    """The tool a program file belongs to, from its file name alone."""
    exact, patterns = _files()
    name = file_name.lower()
    if not unix_sockets.WINDOWS and not name.endswith(".exe"):
        name += ".exe"  # the catalog has the Windows names, and most tools use the same ones elsewhere
    return exact.get(name) or next((v for k, v in patterns if fnmatch.fnmatchcase(name, k)), None)


def signal(row: dict[str, Any]) -> dict[str, Any] | None:
    """A sign for a remote-control tool that is reachable from, or talking to, the internet."""
    if not row.get("remote_ip") or row.get("private_remote"):
        return None
    name = re.split(r"[\\/]", str(row.get("exe") or row.get("process") or ""))[-1]
    tool = tool_for(name)
    if tool is None:
        return None
    return {"id": "remote_tool", "label": "remote control", "severity": "low", "detail": tool}
