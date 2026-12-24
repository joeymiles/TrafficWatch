"""Upload samples: enough to know what is usual, without filling the disk."""
from __future__ import annotations

import sqlite3
from collections import defaultdict

import pytest


@pytest.fixture()
def base(tw, monkeypatch):
    import baseline

    monkeypatch.setattr(baseline, "_upload_recent", {})
    monkeypatch.setattr(baseline, "_pending_uploads", [])
    monkeypatch.setattr(baseline, "_exfil_streak", defaultdict(int))
    return baseline


def test_one_sample_a_minute_is_saved(base):
    for i in range(1800):  # one hour, a reading every two seconds
        base._observe_upload("a", 100.0, 1000.0 + 2 * i, True)
        base._observe_upload("b", 100.0, 1000.0 + 2 * i, True)
    assert len(base._pending_uploads) == 120


def test_every_reading_is_still_checked(base):
    now = 1000.0
    for i in range(30):
        assert base._observe_upload("a", 10_000.0, now + 60 * i, True) == []
    now += 30 * 60
    # A burst of a few seconds, between two saved samples.
    found = [base._observe_upload("a", 900_000.0, now + 2 * i, True) for i in range(3)]
    assert [len(x) for x in found] == [0, 0, 1] and found[2][0]["id"] == "exfil_ish"


def test_clock_set_back_does_not_stop_sampling(base):
    base._observe_upload("a", 1.0, 1_000_000.0, True)
    base._observe_upload("a", 1.0, 5_000.0, True)
    assert len(base._pending_uploads) == 2


def _db(rows):
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE baseline_upload (id INTEGER PRIMARY KEY, proc_key TEXT, ts REAL, bytes_out_rate REAL)")
    c.executemany("INSERT INTO baseline_upload(proc_key, ts, bytes_out_rate) VALUES (?, ?, ?)", rows)
    return c


def test_older_samples_are_thinned_once(base):
    c = _db([(p, 6000.0 + 2 * i, float(i)) for i in range(300) for p in "ab"])  # ten minutes
    base._thin_old_uploads(c)
    count = "SELECT COUNT(*) FROM baseline_upload"
    assert c.execute(count).fetchone()[0] == 20
    assert c.execute("SELECT bytes_out_rate FROM baseline_upload WHERE proc_key = 'a' LIMIT 2").fetchall() == [(0.0,), (30.0,)]
    c.execute("INSERT INTO baseline_upload(proc_key, ts, bytes_out_rate) VALUES ('a', 6000, 1)")
    base._thin_old_uploads(c)
    assert c.execute(count).fetchone()[0] == 21


def test_a_restart_keeps_the_newest_samples(base, monkeypatch):
    import time

    import history

    history.init()
    now = time.time()
    with history._lock:
        c = history._connect()
        c.executemany(
            "INSERT INTO baseline_upload(proc_key, ts, bytes_out_rate) VALUES ('busy', ?, ?)",
            [(now - 60 * i, float(i)) for i in range(2500)],
        )
        c.commit()
    monkeypatch.setattr(base, "_initialized", False)
    base.init()
    try:
        kept = base._upload_recent["busy"]
        assert len(kept) == 2000 and kept[-1][1] == 0.0 and kept[0][1] == 1999.0
    finally:
        with history._lock:
            c.execute("DELETE FROM baseline_upload WHERE proc_key = 'busy'")
            c.commit()
