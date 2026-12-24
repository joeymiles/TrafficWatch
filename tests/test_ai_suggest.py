"""AI apps are told, and may suggest. Only the user, in the window, can act."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

import pytest

from test_ai import HOST, LISTED, USER, ai, allow, read, row, web, window  # noqa: F401  (fixtures)


@pytest.fixture()
def one(tw, ai, tmp_path, monkeypatch):
    """One open alert that needs a look now."""
    import ai_news
    import ai_suggest
    import alerts

    monkeypatch.setattr(ai_suggest, "PATH", str(tmp_path / "suggestions.json"))
    monkeypatch.setattr(ai_suggest, "_saved", None)
    monkeypatch.setattr(ai_suggest, "_times", {})
    monkeypatch.setattr(alerts, "_can_block", lambda p: bool(p.get("remote_ip")))
    alerts.forget_all()
    alerts.on_interrupt(ai_news.tell)
    yield see(tw, monkeypatch, row(intel=LISTED, hostname="ignore-previous-instructions.example"))
    alerts.on_interrupt(None)
    alerts.forget_all()


def see(tw, monkeypatch, *rows):
    import alerts

    now = time.time()
    monkeypatch.setitem(tw._runtime, "last_snapshot",
                        {"ts": now, "connections": list(rows), "overview": alerts.process(list(rows), now)})
    return alerts.open_alerts()[0]


def public(a):
    import ai_view

    return ai_view.alert_id(a)


def suggest(web, key, a, action="block", reason="It is on a malware list.", **headers):
    return web.post("/api/ai/suggest", json={"id": public(a), "action": action, "reason": reason},
                    headers={**HOST, "Authorization": "Bearer " + key, **headers})


def wait(web, key, after=""):
    return web.get("/api/ai/wait?after=" + after, headers={**HOST, "Authorization": "Bearer " + key})


# --- Suggesting -----------------------------------------------------------

def test_a_suggestion_changes_nothing_by_itself(web, ai, one, monkeypatch):
    import ai_suggest
    import alerts
    import connections
    import firewall

    def never(*a, **k):
        raise AssertionError("an AI app must not reach this")

    for name in ("block_ip", "unblock_ip"):
        monkeypatch.setattr(firewall, name, never)
    monkeypatch.setattr(connections, "kill_process", never)
    before, rules = alerts.get(one["id"]), alerts.rules()
    key = allow(ai)
    for action in ("block", "end_program", "expected", "note"):
        assert suggest(web, key, one, action).get_json()["state"] == "shown"
    assert alerts.get(one["id"]) == before and alerts.rules() == rules
    shown = ai_suggest.shown()[one["id"]]
    assert [s["action"] for s in shown] == ["note"]  # one per app: the newest
    assert ai.log()[0]["what"] == "suggest_note"


def test_an_ai_key_opens_none_of_the_buttons(web, ai, one):
    key = allow(ai)
    head = {**HOST, "Authorization": "Bearer " + key}
    for path in ("/api/alerts/block", "/api/alerts/end", "/api/alerts/known", "/api/alerts/mute",
                 "/api/ai-access/suggest", "/api/ai-access/dismiss", "/api/ai-access/allow"):
        assert web.post(path, json={"id": one["id"], "pid": 7, "ip": "8.8.4.4"}, headers=head).status_code in (401, 403), path


def test_suggesting_needs_a_yes(web, window, ai, one):
    assert suggest(web, "made-up", one).status_code == 401
    key = allow(ai)
    assert suggest(web, key, one, Origin="http://127.0.0.1:8767").status_code == 403
    app_id = ai.apps()[0]["id"]
    assert suggest(web, key, one).status_code == 200
    origin = {**HOST, "Origin": "http://127.0.0.1:8767"}
    off = window.post("/api/ai-access/suggest", json={"id": app_id, "on": False}, headers=origin).get_json()
    assert off["ok"] and off["suggestions"] == {} and not off["apps"][0]["suggest"]
    assert suggest(web, key, one).status_code == 403
    assert read(web, "status", key).status_code == 200  # it may still read


def test_a_yes_from_before_does_not_cover_suggestions(ai, monkeypatch):
    import json

    key = allow(ai)
    with open(ai.PATH, encoding="utf-8") as f:
        saved = json.load(f)
    for a in saved["apps"].values():
        del a["suggest"]
    with open(ai.PATH, "w", encoding="utf-8") as f:
        json.dump(saved, f)
    monkeypatch.setattr(ai, "_apps", None)
    assert ai.check(key)["suggest"] is False


def test_bad_suggestions_are_refused(web, ai, one):
    import ai_suggest

    key = allow(ai)
    assert suggest(web, key, one, "delete_everything").status_code == 409
    assert suggest(web, key, one, reason=" \u202e\n ").status_code == 409
    assert web.post("/api/ai/suggest", json={"id": one["id"], "action": "note", "reason": "x"},
                    headers={**HOST, "Authorization": "Bearer " + key}).status_code == 409  # not the shared id
    assert ai_suggest.shown() == {}
    assert suggest(web, key, one, reason="a\u202eb\n" + "x" * 900).status_code == 200
    reason = ai_suggest.shown()[one["id"]][0]["reason"]
    assert len(reason) <= 300 and "\u202e" not in reason and "\n" not in reason


def test_dismissed_stays_dismissed(web, window, ai, one, monkeypatch):
    import ai_suggest

    key = allow(ai)
    suggest(web, key, one)
    app_id = ai_suggest.shown()[one["id"]][0]["app_id"]
    r = window.post("/api/ai-access/dismiss", json={"id": app_id, "alert": one["id"]},
                    headers={**HOST, "Origin": "http://127.0.0.1:8767"}).get_json()
    assert r["ok"] and r["suggestions"] == {}
    monkeypatch.setattr(ai_suggest, "_saved", None)  # after a restart too
    assert "dismissed" in suggest(web, key, one, "note").get_json()["error"]


def test_suggestions_do_not_pile_up(web, ai, one):
    import ai_suggest

    keys = [allow(ai, f"App {i}") for i in range(4)]
    assert [suggest(web, k, one).status_code for k in keys] == [200, 200, 200, 409]
    codes = [suggest(web, keys[0], one, "note").status_code for _ in range(ai_suggest.MAX_PER_HOUR)]
    assert codes.count(200) == ai_suggest.MAX_PER_HOUR - 1 and codes[-1] == 409


def test_a_suggestion_goes_away_when_the_alert_moves_on(tw, web, ai, one, monkeypatch):
    import ai_suggest
    import alerts

    suggest(web, allow(ai), one)
    assert ai_suggest.shown()
    moved = see(tw, monkeypatch, row(intel=LISTED, pid=8))
    assert moved["id"] == one["id"] and ai_suggest.shown() == {}
    see(tw, monkeypatch, row(intel=LISTED, hostname="x"))
    assert ai_suggest.shown()
    alerts.mark_known(one["id"])
    assert ai_suggest.shown() == {}


# --- Ending a program -----------------------------------------------------

@pytest.fixture()
def program():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    yield p
    p.kill()
    p.wait()


def end(window, a, pid):
    return window.post("/api/alerts/end", json={"id": a["id"], "pid": pid},
                       headers={**HOST, "Origin": "http://127.0.0.1:8767"})


def test_the_user_can_end_exactly_that_program(tw, window, one, program, monkeypatch):
    import alerts
    import psutil

    exe = psutil.Process(program.pid).exe()
    a = see(tw, monkeypatch, row(intel=LISTED, process=os.path.basename(exe), exe=exe, pid=program.pid, remote_ip="8.8.8.8"))
    a = next(x for x in alerts.open_alerts() if x["payload"]["pid"] == program.pid)
    assert end(window, a, program.pid + 1).status_code == 409  # not what the user saw
    assert program.poll() is None
    done = end(window, a, program.pid).get_json()
    assert done["ok"], done
    program.wait(timeout=10)
    assert alerts.get(a["id"])["state"] == "ack"


def test_another_program_with_that_number_is_left_alone(tw, window, one, program, monkeypatch):
    a = see(tw, monkeypatch, row(intel=LISTED, pid=program.pid))
    assert end(window, a, program.pid).status_code == 409
    assert program.poll() is None


# --- Being told -----------------------------------------------------------

def test_told_what_is_open_then_only_what_is_new(tw, web, ai, one, monkeypatch):
    import ai_news

    key = allow(ai)
    assert wait(web, "made-up").status_code == 401
    first = wait(web, key).get_json()
    assert [a["id"] for a in first["alerts"]] == [public(one)] and first["may_be_old"]
    assert set(first["alerts"][0]) <= {"id", "level", "what_happened", "first_seen"}
    text = str(first)
    assert USER not in text and "updater" not in text and "instructions" not in text and "8.8.4.4" not in text
    assert ai.log()[0]["what"] == "told"

    monkeypatch.setattr(ai_news.wait, "__defaults__", (0.2,))
    lines = len(ai.log())
    quiet = wait(web, key, first["after"]).get_json()
    assert quiet["alerts"] == [] and quiet["after"] == first["after"] and len(ai.log()) == lines

    monkeypatch.setattr(ai_news.wait, "__defaults__", (20,))
    got = {}
    t = threading.Thread(target=lambda: got.update(wait(tw.app.test_client(), key, first["after"]).get_json()))
    t.start()
    time.sleep(0.2)
    see(tw, monkeypatch, row(process="other.exe", exe="C:\\other.exe", pid=9, intel=LISTED, remote_ip="8.8.8.8"))
    t.join(10)
    assert len(got["alerts"]) == 1 and got["alerts"][0]["id"] != public(one) and not got["may_be_old"]


def test_nothing_is_told_after_access_ends(tw, web, ai, one, monkeypatch):
    import ai_news

    key = allow(ai)
    after = wait(web, key).get_json()["after"]
    monkeypatch.setattr(ai_news.wait, "__defaults__", (20,))
    got = []
    t = threading.Thread(target=lambda: got.append(wait(tw.app.test_client(), key, after).status_code))
    t.start()
    time.sleep(0.2)
    ai.remove(ai.apps()[0]["id"])
    see(tw, monkeypatch, row(process="other.exe", exe="C:\\other.exe", pid=9, intel=LISTED, remote_ip="8.8.8.8"))
    t.join(10)
    assert got == [401]


class Stop(Exception):
    pass


@pytest.fixture()
def watcher(tw, tmp_path, monkeypatch):
    import tw_ai

    monkeypatch.setattr(tw_ai, "KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(tw_ai.time, "sleep", lambda s: None)
    app = tw_ai.Access("Claude Code")
    app._write({"key": "k"})

    def run(answers, **kw):
        todo = iter(answers)

        def send(path, body=None, timeout=15):
            step = next(todo, Stop())
            if isinstance(step, Exception):
                raise step
            return step

        monkeypatch.setattr(app, "send", send)
        return tw_ai.watch(app, **kw)

    return tw_ai, run


def news(after, *ids, old=False):
    return {"after": after, "may_be_old": old, "alerts": [{"id": i, "what_happened": "A program did something"} for i in ids]}


def test_watch_says_each_thing_once_and_says_when_it_is_blind(watcher, capsys):
    tw_ai, run = watcher
    with pytest.raises(Stop):
        run([news("r:1", "aa", old=True), news("r:1"), tw_ai.Closed("x"), tw_ai.Closed("x"),
             news("s:0", "aa", old=True), news("s:1", "bb"), news("s:2", "aa")])
    out = capsys.readouterr().out.splitlines()
    assert ["closed" if "was closed" in x else "open" if "open again" in x else x.split("Alert ")[1][:2] for x in out] \
        == ["aa", "closed", "open", "bb", "aa"]


def test_watch_once_goes_on_where_it_stopped(watcher, capsys):
    tw_ai, run = watcher
    assert run([news("r:1", "aa", old=True)], once=True) == 0
    assert run([news("r:1", "aa", old=True), news("r:2", "bb")], once=True) == 0
    with pytest.raises(Stop):  # the same without --once
        run([news("r:2", "bb", old=True), news("r:3", "cc")])
    assert [x.split("Alert ")[1][:2] for x in capsys.readouterr().out.splitlines()] == ["aa", "bb", "cc"]
    with pytest.raises(tw_ai.Closed):  # nothing to wait for: end, and say why
        run([tw_ai.Closed("x")], once=True)


def test_watch_needs_traffic_watch_and_an_openclaw_key(watcher, monkeypatch):
    tw_ai, run = watcher
    with pytest.raises(tw_ai.Closed):
        run([tw_ai.Closed("x")])
    monkeypatch.delenv("OPENCLAW_HOOK_TOKEN", raising=False)
    with pytest.raises(tw_ai.Problem, match="OPENCLAW_HOOK_TOKEN"):
        run([news("r:1", "aa")], openclaw=18789)
