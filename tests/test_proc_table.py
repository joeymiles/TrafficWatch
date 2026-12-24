"""The one-look process list, and checks that must not hold up or mislead the main loop."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

import psutil
import pytest

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows process list")


def test_names_parents_and_paths_match_psutil(tw):
    import proc_table

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        proc_table.refresh()
        me = psutil.Process(os.getpid())
        assert proc_table.name(me.pid) == me.name()
        assert proc_table.parent_name(child.pid) == me.name()
        assert os.path.samefile(proc_table.exe(me.pid), me.exe())
    finally:
        child.kill()
        child.wait()


def test_missing_and_odd_pids_are_safe(tw):
    import proc_table

    proc_table.refresh()
    for pid in (None, 0, -1, 2**31 - 5):
        assert proc_table.name(pid) is None
        assert proc_table.parent_name(pid) is None
        assert proc_table.exe(pid) is None


def test_reused_pid_does_not_keep_the_old_path(tw, monkeypatch):
    import proc_table

    pid = os.getpid()
    started = [111]
    monkeypatch.setattr(proc_table, "_created", lambda p: started[0], raising=False)
    monkeypatch.setattr(proc_table, "_table", {pid: (1, "same.exe")})
    monkeypatch.setattr(proc_table, "_paths", {pid: ((1, "same.exe", 111), time.monotonic(), "/old")})
    assert proc_table.exe(pid) == "/old"
    started[0] = 222  # same number, name and parent, but a different program
    assert proc_table.exe(pid) != "/old"


def test_unknown_start_time_is_never_cached(tw, monkeypatch):
    import proc_table

    pid = os.getpid()
    monkeypatch.setattr(proc_table, "_created", lambda p: None)
    monkeypatch.setattr(proc_table, "_table", {pid: (1, "x.exe")})
    monkeypatch.setattr(proc_table, "_paths", {pid: ((1, "x.exe", None), time.monotonic(), "/old")})
    assert proc_table.exe(pid) != "/old"


def test_ending_a_program_checks_its_live_name(tw, monkeypatch):
    import connections
    import proc_table

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        monkeypatch.setattr(proc_table, "_table", {child.pid: (1, "old-name.exe")})
        done = connections.kill_process(child.pid, confirm_name="old-name.exe")
        assert not done["ok"] and "mismatch" in done["error"]
        assert child.poll() is None
    finally:
        child.kill()
        child.wait()


@windows_only
def test_one_look_replaces_per_process_reads(tw, monkeypatch):
    import proc_table

    proc_table.refresh()
    monkeypatch.setattr(proc_table.psutil, "Process", lambda pid: pytest.fail("asked one by one"))
    assert len([p for p in proc_table._table if proc_table.name(p)]) > 5


@pytest.mark.parametrize("name", ["net_context", "config_drift"])
def test_slow_checks_do_not_hold_up_the_loop(tw, monkeypatch, name):
    import importlib

    mod = importlib.import_module(name)
    go, ran = threading.Event(), threading.Event()

    def slow(force=False):
        ran.set()
        go.wait(10)
        return ({}, False) if name == "net_context" else []

    monkeypatch.setattr(mod, "poll", slow)
    monkeypatch.setattr(mod, "_busy", False)
    monkeypatch.setattr(mod, "_last_poll", 0.0)
    if name == "net_context":
        monkeypatch.setattr(mod, "_seen_links", None)
    start = time.monotonic()
    mod.poll_soon()
    mod.poll_soon()
    assert time.monotonic() - start < 5
    assert ran.wait(5)
    go.set()


def test_failed_look_is_not_reported_as_a_change(tw, monkeypatch, tmp_path):
    import config_drift
    import net_context

    monkeypatch.setattr(config_drift.unix_sockets, "WINDOWS", True)
    good = {"dns": [{"alias": "Wi-Fi", "servers": ["9.9.9.9"]}]}
    monkeypatch.setattr(config_drift, "_prev", config_drift._canon(good))
    monkeypatch.setattr(config_drift, "_snapshot_windows", lambda: {"ok": False, "dns": []})
    monkeypatch.setattr(config_drift, "STATE_PATH", str(tmp_path / "state.json"))
    assert config_drift.poll(force=True) == []
    assert config_drift.status()["failed_in_a_row"] >= 1
    # The hosts file is read directly, so a change there is still caught.
    monkeypatch.setattr(config_drift, "_snapshot_windows", lambda: {"ok": False, "hosts_hash": "b" * 64})
    monkeypatch.setitem(config_drift._prev, "hosts_hash", "a" * 64)
    assert [c["field"] for c in config_drift.poll(force=True)] == ["hosts_hash"]
    monkeypatch.setattr(net_context, "_last", {"ok": True, "trust": "trusted"})
    monkeypatch.setattr(net_context, "_last_fp", "before")
    monkeypatch.setattr(net_context, "_poll_windows", lambda: {"ok": False, "error": "timeout"})
    ctx, changed = net_context.poll(force=True)
    assert not changed and ctx["trust"] == "trusted"
    assert net_context._last_fp == "before"


def test_state_saved_by_an_older_version_is_not_a_change(tw):
    import config_drift

    old = {"dns": [], "fw_rule_count": 400}
    assert config_drift._diff(old, {"dns": [], "fw_rules": 955}) == []
    assert config_drift._diff({"fw_rules": 1}, {"fw_rules": 2})


def test_new_network_is_not_vouched_for_until_looked_at(tw, monkeypatch):
    import net_context

    monkeypatch.setattr(net_context, "_last", {"ok": True, "trust": "trusted"})
    monkeypatch.setattr(net_context, "_seen_links", (("Wi-Fi", "192.0.2.5"),))
    monkeypatch.setattr(net_context, "_links", lambda: (("Wi-Fi", "198.51.100.7"),))
    monkeypatch.setattr(net_context, "_busy", True)
    ctx, _ = net_context.poll_soon()
    assert ctx["trust"] is None and ctx["stale"]
