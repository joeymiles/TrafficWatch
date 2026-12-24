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
    monkeypatch.setattr(proc_table, "_table", {pid: (1, "old.exe")})
    monkeypatch.setattr(proc_table, "_paths", {pid: ((1, "old.exe"), time.monotonic(), "/old")})
    assert proc_table.exe(pid) == "/old"
    monkeypatch.setattr(proc_table, "_table", {pid: (1, "new.exe")})
    assert proc_table.exe(pid) != "/old"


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
        monkeypatch.setattr(mod, "_last_links", None)
    start = time.monotonic()
    mod.poll_soon()
    mod.poll_soon()
    assert time.monotonic() - start < 5
    assert ran.wait(5)
    go.set()


def test_failed_look_is_not_reported_as_a_change(tw, monkeypatch):
    import config_drift
    import net_context

    monkeypatch.setattr(config_drift.os, "name", "nt")
    good = {"dns": [{"alias": "Wi-Fi", "servers": ["9.9.9.9"]}]}
    monkeypatch.setattr(config_drift, "_prev", config_drift._canon(good))
    monkeypatch.setattr(config_drift, "_snapshot_windows", lambda: {"ok": False, "dns": []})
    assert config_drift.poll(force=True) == []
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
