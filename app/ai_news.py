"""Tell the AI apps that wait for news when something needs a look now.

An app asks once and the answer comes when there is something to say, so nobody
has to keep asking. Only alerts that also interrupt the user are told.
"""
from __future__ import annotations

import secrets
import threading
import time
from collections import deque
from typing import Any

import alerts

WAIT_SEC = 25.0
MAX_WAITING = 8  # each one holds a thread

_cond = threading.Condition()
_run = secrets.token_hex(4)  # numbers start again when Traffic Watch does
_news: deque[tuple[int, str]] = deque(maxlen=50)
_last = 0
_waiting = 0


def tell(alert: dict[str, Any]) -> None:
    global _last
    with _cond:
        _last += 1
        _news.append((_last, str(alert["id"])))
        _cond.notify_all()


def wait(after: Any, seconds: float = WAIT_SEC) -> tuple[str, list[dict[str, Any]], bool] | None:
    """(where to go on from, alerts that need a look now, whether they may be old news).

    Without a known place to go on from, the answer is what is open right now.
    None when too many apps wait already.
    """
    global _waiting
    run, _, n = str(after or "").partition(":")
    with _cond:
        if run != _run or not (n.isascii() and n.isdigit() and int(n) <= _last):
            found = None
            mark = f"{_run}:{_last}"
        else:
            if _waiting >= MAX_WAITING:
                return None
            _waiting += 1
            try:
                end = time.monotonic() + seconds
                while _last <= int(n) and (left := end - time.monotonic()) > 0:
                    _cond.wait(left)
            finally:
                _waiting -= 1
            found = {aid for i, aid in _news if i > int(n)}
            mark = f"{_run}:{_last}"
    if found is not None and not found:
        return mark, [], False
    now_open = [a for a in alerts.open_alerts() if a["level"] == "interrupt"]
    return mark, [a for a in now_open if found is None or a["id"] in found], found is None
