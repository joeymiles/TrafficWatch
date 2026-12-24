"""The icon near the clock goes away with the app, and a leftover one at the next start."""
from __future__ import annotations

import json
import types

import pytest


@pytest.fixture()
def tray(tw, tmp_path, monkeypatch):
    import tray_icon

    gone = []
    monkeypatch.setattr(tray_icon, "PATH", str(tmp_path / "tray_icon.json"))
    monkeypatch.setattr(tray_icon, "_delete", gone.append)
    monkeypatch.setattr(tray_icon, "_is_window", lambda hwnd: False)
    tray_icon.gone = gone
    yield tray_icon
    del tray_icon.gone


ICON = types.SimpleNamespace(_hwnd=42)


def test_removed_when_the_app_ends(tray):
    tray.remember(ICON)
    tray.remove(ICON)
    assert tray.gone == [42]
    assert not tray.clear_leftover() and tray.gone == [42]


def test_a_leftover_is_removed_once_at_the_next_start(tray):
    tray.remember(ICON)
    assert tray.clear_leftover() and tray.gone == [42]
    assert not tray.clear_leftover() and tray.gone == [42]


def test_an_icon_in_use_is_left_alone(tray, monkeypatch):
    tray.remember(ICON)
    monkeypatch.setattr(tray, "_is_window", lambda hwnd: True)
    assert not tray.clear_leftover() and tray.gone == []
    with open(tray.PATH, encoding="ascii") as f:
        assert json.load(f) == {"hwnd": 42}


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"hwnd": "x"}'])
def test_a_broken_record_does_no_harm(tray, text):
    with open(tray.PATH, "w", encoding="ascii") as f:
        f.write(text)
    assert not tray.clear_leftover() and tray.gone == []


def test_quit_in_the_window_uses_the_quit_that_removes_the_icon(tw, monkeypatch):
    import threading

    called = threading.Event()
    monkeypatch.setitem(tw._runtime, "desktop", True)
    monkeypatch.setitem(tw._runtime, "desktop_quit_fn", called.set)
    c = tw.app.test_client()
    c.set_cookie(tw.TW_SESSION_COOKIE, tw.create_session(), domain="127.0.0.1")
    r = c.post("/api/quit", headers={"Host": "127.0.0.1:8767", "Origin": "http://127.0.0.1:8767"})
    assert r.get_json()["ok"] and called.wait(5)
