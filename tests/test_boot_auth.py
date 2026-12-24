"""TW-AUTH-001: nothing reachable without a session may hand out a login."""
from __future__ import annotations

import re

import pytest

from conftest import REPO

HOST = {"Host": "127.0.0.1:8767"}

# Reachable without a session on purpose. None of them may give out a login
# unless the caller already holds a one-time ticket, code or token.
PUBLIC = {
    "/",
    "/pair",
    "/api/pair",
    "/api/boot-ping",
    "/api/desktop/show",
    "/api/ai/ask",  # an AI app may ask; only the window can say yes (test_ai.py)
    "/api/ai/claim",
    "/static/<path:filename>",
}


@pytest.fixture(params=[True, False], ids=["desktop", "browser"])
def mode(tw, request):
    before = tw._runtime.get("desktop")
    tw._runtime["desktop"] = request.param
    yield request.param
    tw._runtime["desktop"] = before


def _concrete(rule: str) -> str:
    rule = re.sub(r"<int:[^>]+>", "4", rule)
    return re.sub(r"<[^>]+>", "x", rule)


def test_old_boot_script_gives_no_ticket(tw, mode):
    before = dict(tw._boot_tickets)
    r = tw.app.test_client().get("/api/boot-ready.js", headers=HOST)
    assert r.status_code == 404
    assert "boot=" not in r.get_data(as_text=True)
    assert tw._boot_tickets == before


def test_no_route_grants_a_login_to_a_stranger(tw, mode):
    tw._boot_tickets.clear()
    tw._pair_codes.clear()
    tw._sessions.clear()
    seen = 0
    for rule in tw.app.url_map.iter_rules():
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            r = tw.app.test_client().open(_concrete(rule.rule), method=method, headers=HOST)
            where = f"{method} {rule.rule}"
            seen += 1
            assert tw.TW_SESSION_COOKIE not in (r.headers.get("Set-Cookie") or ""), where
            if rule.rule not in PUBLIC:
                assert r.status_code == 401, where
    assert seen > 20
    assert not tw._boot_tickets
    assert not tw._pair_codes
    assert not tw._sessions


def test_boot_ping_reveals_only_identity(tw, mode):
    r = tw.app.test_client().get("/api/boot-ping", headers=HOST)
    assert set(r.get_json()) == {"ok", "pid", "instance_id", "desktop"}


def test_desktop_window_ticket_still_works_once(tw, mode):
    ticket = tw.create_boot_ticket()
    window = tw.app.test_client()
    assert window.get("/?boot=" + ticket, headers=HOST).status_code == 302
    assert window.get("/api/session", headers=HOST).status_code == 200
    assert tw.app.test_client().get("/?boot=" + ticket, headers=HOST).status_code == 401


@pytest.mark.parametrize("ticket", ["wrong", "x" * 43, "%00"])
def test_wrong_ticket_is_refused(tw, ticket):
    assert tw.app.test_client().get("/?boot=" + ticket, headers=HOST).status_code == 401


def test_expired_ticket_is_refused(tw):
    ticket = tw.create_boot_ticket()
    tw._boot_tickets[ticket] = 1.0
    assert tw.app.test_client().get("/?boot=" + ticket, headers=HOST).status_code == 401


@pytest.mark.parametrize("name", ["app.py", "desktop.py", "static/js/boot.js", "static/js/app.js"])
def test_nothing_calls_the_old_boot_script(name):
    assert "boot-ready" not in (REPO / "app" / name).read_text(encoding="utf-8")
