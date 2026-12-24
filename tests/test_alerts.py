"""Alert levels, verdicts, notifications and the user's answers (Phase 2)."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import subprocess
import sys
import time
import types

import pytest

HOST = {"Host": "127.0.0.1:8767", "Origin": "http://127.0.0.1:8767"}
UNSIGNED = {"signed": False, "status": "NotSigned"}
SIGNED = {"signed": True, "status": "Valid", "publisher": "Good Maker"}
T0 = 1_800_000_000.0


@pytest.fixture
def al(tw, monkeypatch, tmp_path):
    import alerts
    import history
    import prefs

    monkeypatch.setattr(history, "DB_PATH", str(tmp_path / "history.sqlite"))
    monkeypatch.setattr(prefs, "PATH", str(tmp_path / "prefs.json"))
    _fresh(alerts, history)
    told = []
    monkeypatch.setattr(alerts, "_on_interrupt", told.append)
    alerts.told = told
    yield alerts
    _fresh(alerts, history)


def _fresh(alerts, history):
    """As if the app had just been started."""
    if history._conn is not None:
        history._conn.close()
    history._conn = None
    history._initialized = False
    for store in (alerts._alerts, alerts._mutes, alerts._trust, alerts._evidence, alerts._dirty):
        store.clear()
    alerts._ready = False
    alerts._moved_at = 0.0


def row(name="tool.exe", auth=UNSIGNED, signals=(), intel=None, **more):
    base = {
        "process": name, "exe": f"C:\\x\\{name}", "pid": 10, "remote_ip": "8.8.4.4", "remote_port": 443,
        "local_ip": "192.168.1.5", "local_port": 50000, "direction": "outbound", "status": "ESTABLISHED",
        "proto": "tcp", "private_remote": False, "authenticode": auth, "intel": intel or {"hit": False},
        "signals": [{"id": i, "severity": s, "label": i, "detail": ""} for i, s in signals],
    }
    return {**base, **more}


LISTED = {"hit": True, "severity": "high", "lists": ["feodo_ip"]}
SOFT_LISTED = {"hit": True, "severity": "medium", "lists": ["tor_exits"]}


# --- Programs that are only named like a browser --------------------------

CHROME = "chrome.exe" if sys.platform == "win32" else "chrome"
NAMELESS = {"signed": False, "status": "UnknownError", "publisher": "Homemade"}
UNREADABLE = {"signed": False, "status": "UnknownError", "publisher": None}


def _lookups(auth, name=CHROME):
    import dns_detect
    import doh_detect

    r = row(name, auth, exe=f"/opt/x/{name}", remote_ip="1.1.1.1")
    r["dns_queries"] = [f"{i}k3vq9xz7wq2.xyz" for i in range(60)]
    rows = doh_detect.attach_doh_signals(dns_detect.attach_dns_signals([r]))
    return rows, {s["id"]: s["severity"] for s in rows[0]["signals"] if s["id"] in ("dns_burst", "doh_unusual")}


@pytest.mark.parametrize("auth", [SIGNED, None, {"status": "pending"}, {"status": "timeout"}, UNREADABLE])
def test_a_browser_keeps_its_exceptions_until_the_answer_is_clear(al, auth):
    assert _lookups(auth)[1] == {}


@pytest.mark.parametrize("auth", [UNSIGNED, NAMELESS, {**NAMELESS, "publisher": ""}, {"status": "skipped"}])
def test_a_browser_without_a_maker_gets_quiet_entries(al, auth):
    rows, signs = _lookups(auth)
    assert signs == {"dns_burst": "low", "doh_unusual": "low"}
    # New on this computer as well: for any other program, that would be two strong signs.
    rows[0]["signals"] += row(signals=[("new_binary_network", "medium")])["signals"]
    al.process(rows, T0)
    levels = {a["payload"]["signal_id"]: a["level"] for a in al._alerts.values()}
    assert levels["dns_burst"] == levels["doh_unusual"] == "review" and "multi" not in levels
    assert not al.told


def test_a_changed_browser_counts_in_full(al):
    rows, signs = _lookups({"signed": False, "status": "HashMismatch", "publisher": "Good Maker"})
    assert signs == {"dns_burst": "medium", "doh_unusual": "medium"}
    rows[0]["signals"] += row(signals=[("new_binary_network", "medium")])["signals"]
    al.process(rows, T0)
    assert len(al.told) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="svchost.exe is part of Windows")
def test_a_fake_part_of_windows_counts_in_full(al):
    assert _lookups(SIGNED, "svchost.exe")[1].get("doh_unusual") is None
    assert _lookups(UNSIGNED, "svchost.exe")[1]["doh_unusual"] == "medium"


def test_another_program_is_judged_as_before(al):
    assert _lookups(UNSIGNED, "tool.exe")[1] == {"dns_burst": "medium", "doh_unusual": "medium"}


# --- Every simulated attack is caught -------------------------------------

@pytest.mark.parametrize(
    "rows",
    [
        [row(intel=LISTED)],
        [row(auth=SIGNED, intel=LISTED)],
        [row(intel={**LISTED, "lists": ["threatfox_ip"]}), row("other.exe")],
        [row(signals=[("suspicious_path", "medium"), ("beacon", "medium")])],
        [row(signals=[("beacon", "medium")]), row(signals=[("exfil_ish", "medium")], remote_ip="9.9.9.9")],
        [row(signals=[("combined_threat", "high"), ("dns_burst", "medium")])],
        [row(signals=[("odd_lineage", "medium"), ("beacon", "medium")])],
        [row(auth=SIGNED, signals=[("odd_lineage", "medium"), ("exfil_ish", "medium")])],
        [row(intel=SOFT_LISTED, signals=[("beacon", "medium")])],
    ],
    ids=["listed", "listed-signed", "threatfox", "path+beacon", "beacon+upload", "stack+dns",
         "lineage+beacon", "signed-abuse", "soft-list+beacon"],
)
def test_attacks_interrupt_once(al, rows):
    first = al.process(rows, T0)
    assert first["state"] == "act" and first["interrupts"] == 1
    assert first["alerts"][0]["verdict"] == "suspicious"
    for i in range(1, 50):
        al.process(rows, T0 + 2 * i)
    assert len(al.told) == 1


def test_signs_seen_minutes_apart_still_add_up(al):
    al.process([row(signals=[("beacon", "medium")])], T0)
    assert al.process([row(signals=[("exfil_ish", "medium")])], T0 + 1800)["interrupts"] == 1


def test_old_signs_do_not_add_up(al):
    al.process([row(signals=[("beacon", "medium")])], T0)
    assert al.process([row(signals=[("exfil_ish", "medium")])], T0 + 2 * 3600)["interrupts"] == 0


# --- No false alarms ------------------------------------------------------

@pytest.mark.parametrize(
    "rows",
    [
        [row(auth=SIGNED, signals=[("beacon", "medium"), ("asn_rotating", "medium"), ("dns_rare", "medium")])],
        [row(auth=SIGNED, signals=[("new_binary_network", "medium"), ("baseline_depart", "medium")])],
        [row(auth=SIGNED, signals=[("hash_changed_same_publisher", "high")])],
        [row(auth=None, signals=[("new_binary_network", "medium"), ("baseline_depart", "medium")])],
        [row(signals=[("net_context_change", "medium")], direction="system", process="(system)")],
        [row(auth=SIGNED, signals=[("new_listener", "high")], direction="listen", remote_ip=None)],
        [row(signals=[("new_listener", "high")], direction="listen", remote_ip=None, local_ip="127.0.0.1")],
    ],
    ids=["browser", "signed-new", "signed-update", "unknown-maker", "new-network", "signed-listener", "local-listener"],
)
def test_routine_things_stay_quiet(al, rows):
    now = al.process(rows, T0)
    assert now["state"] == "clear" and now["alerts"] == []
    assert not al.told
    assert {a["verdict"] for a in al.list_alerts(max_age_sec=1e12)} == {"expected"}


def test_backup_program_uploading_and_looking_things_up_does_not_interrupt(al):
    rows = [row("backup.exe", SIGNED, [("exfil_ish", "medium"), ("dns_burst", "medium"), ("beacon", "medium")])]
    assert al.process(rows, T0)["interrupts"] == 0
    assert not al.told


def test_one_sign_is_a_quiet_review(al):
    now = al.process([row(signals=[("beacon", "medium")])], T0)
    assert now["state"] == "look" and now["alerts"][0]["verdict"] == "unsure"
    assert not al.told


def drift(detail, sign="config_drift", digest=None):
    r = row(direction="system", process="(system)", exe=None, remote_ip=None)
    r["signals"] = [{"id": sign, "severity": "medium", "label": "x", "detail": detail,
                     "digest": digest or detail}]
    return r


def test_new_dns_is_normal_on_a_new_network_only(al):
    moved = [drift("moved", "net_context_change"), drift("dns: a -> b")]
    assert al.process(moved, T0)["state"] == "clear"
    assert al.process([drift("dns: b -> c")], T0 + 60)["state"] == "look"  # only the first one


def test_long_settings_are_compared_in_full(al):
    text = "dns: " + "a" * 240 + "..."
    aid = al.process([drift(text, digest="one")], T0)["alerts"][0]["id"]
    al.mark_known(aid)
    assert al.process([drift(text, digest="one")], T0 + 400)["state"] == "clear"
    assert al.process([drift(text, digest="two")], T0 + 800)["state"] == "look"


def test_every_settings_change_is_passed_on(tw, monkeypatch):
    import config_drift

    before = {k: "a" for k in ("dns", "adapters", "winhttp_proxy", "wininet_proxy", "hosts_hash")}
    found = [{"id": "config_drift", "label": "x", "severity": "medium", "digest": c["digest"],
              "detail": c["field"] + ":"} for c in config_drift._diff(before, {k: "b" for k in before})]
    monkeypatch.setattr(config_drift, "poll_soon", lambda: found)
    assert len(config_drift.attach_drift([])[0]["signals"]) == 5


def test_knowing_one_settings_change_does_not_cover_the_next(al):
    aid = al.process([drift("winhttp_proxy: none -> 10.0.0.1")], T0)["alerts"][0]["id"]
    al.mark_known(aid)
    assert al.overview([], T0 + 1)["state"] == "clear"
    assert al.process([drift("winhttp_proxy: 10.0.0.1 -> 6.6.6.6")], T0 + 400)["state"] == "look"


def test_program_updates_do_not_count_as_settings_changes(al):
    assert al.process([drift("fw_rules: 900 -> 903")], T0)["state"] == "clear"
    assert al.process([drift("winhttp_proxy: none -> 10.0.0.1")], T0 + 2)["state"] == "look"


def test_names_cannot_raise_a_level_or_break_a_sentence(al):
    nasty = "<b>APT28</b>\u202e\n" + "x" * 500
    now = al.process([row(nasty, signals=[("beacon", "medium")])], T0)
    a = now["alerts"][0]
    assert a["level"] == "review"
    assert "\n" not in a["summary"] and "\u202e" not in a["summary"] and len(a["summary"]) < 120


def test_signature_that_arrives_later_settles_the_alert(al):
    pending = {"signed": None, "status": "pending"}
    al.process([row(auth=pending, signals=[("beacon", "medium")])], T0)
    now = al.process([row(auth=SIGNED)], T0 + 5)
    assert now["state"] == "clear"


def test_closing_connection_is_not_a_second_alert(al):
    al.process([row(intel=LISTED)], T0)
    closing = row("?", None, intel=LISTED, exe=None, pid=0, status="TIME_WAIT")
    assert al.process([closing], T0 + 4)["interrupts"] == 1
    assert len(al.told) == 1


# --- The user's answers ---------------------------------------------------

def test_known_stays_quiet_until_it_gets_worse(al):
    quiet = [row(signals=[("beacon", "medium")])]
    aid = al.process(quiet, T0)["alerts"][0]["id"]
    assert al.mark_known(aid)["verdict"] == "expected"
    assert al.process(quiet, T0 + 9)["state"] == "clear"
    worse = [row(signals=[("beacon", "medium"), ("exfil_ish", "medium")])]
    assert al.process(worse, T0 + 12)["state"] == "act"


def test_known_covers_only_that_address(al):
    aid = al.process([row(intel=LISTED)], T0)["alerts"][0]["id"]
    al.mark_known(aid)
    assert al.process([row(intel=LISTED)], T0 + 2)["state"] == "clear"
    assert al.process([row(intel=LISTED, remote_ip="9.9.9.9")], T0 + 4)["state"] == "act"


def test_undo_brings_it_back(al):
    aid = al.process([row(intel=LISTED)], T0)["alerts"][0]["id"]
    al.mark_known(aid)
    al.reopen(aid)
    now = al.overview([], T0 + 1)
    assert now["state"] == "act" and now["alerts"][0]["verdict"] == "suspicious"


def test_block_that_ended_reopens_if_it_goes_on(al, monkeypatch):
    monkeypatch.setattr(al.time, "time", lambda: T0)
    aid = al.process([row(intel=LISTED)], T0)["alerts"][0]["id"]
    al.mark_blocked(aid, "8.8.4.4", 60)
    assert al.process([row(intel=LISTED)], T0 + 1800)["state"] == "clear"
    assert al.process([row(intel=LISTED)], T0 + 3700)["state"] == "act"


def test_mute_and_trust_never_hide_a_listed_address(al):
    al.set_mute(al.mute_key(row()), True)
    al.set_trust("C:\\x\\tool.exe", "", "", True)
    assert al.process([row(signals=[("beacon", "medium")])], T0)["state"] == "clear"
    assert al.process([row(intel=LISTED)], T0 + 2)["state"] == "act"


def test_trust_ends_when_the_file_changes(al):
    al.set_trust("C:\\x\\tool.exe", "", "a" * 64, True)
    assert al.is_trusted(row(exe_sha256="a" * 64))
    assert not al.is_trusted(row(exe_sha256="b" * 64))


def test_everything_survives_a_restart(al):
    import history

    aid = al.process([row(intel=LISTED)], T0)["alerts"][0]["id"]
    al.mark_known(aid)
    al.set_mute("mute|x|port:443", True)
    al.set_trust("C:\\a.exe", "Maker", "", True)
    al.save(force=True)
    _fresh(al, history)
    assert al.process([row(intel=LISTED)], T0 + 5)["state"] == "clear"
    assert al.rules() == {"trust": [{"exe": "c:\\a.exe", "signer": "maker", "hash": ""}], "mute": ["mute|x|port:443"]}
    assert len(al.told) == 1


def test_older_history_is_kept_and_not_reopened(al, tmp_path):
    import history

    history.init()
    now = al.time.time()
    with sqlite3.connect(tmp_path / "history.sqlite") as c:
        for aid, state in (("a.exe||port:443|beacon", "active"), ("b.exe||port:443|exfil_ish", "muted")):
            c.execute(
                "INSERT INTO alerts(id, first_seen, last_seen, count, state, payload) VALUES (?,?,?,?,?,?)",
                (aid, now - 900, now - 600, 7, state, json.dumps({"process": aid[:5], "exe": aid[:5]})),
            )
    assert al.open_alerts() == []
    kept = {a["id"]: a for a in al.list_alerts()}
    assert kept["a.exe||port:443|beacon"]["count"] == 7
    assert kept["b.exe||port:443|exfil_ish"]["verdict"] == "expected"
    assert not al.told


# --- Notifications --------------------------------------------------------

@pytest.fixture
def sent(al, monkeypatch):
    import notify

    out = []
    monkeypatch.setattr(notify, "_last_by_program", {})
    monkeypatch.setattr(notify, "_recent", type(notify._recent)())
    notify.use_tray(lambda title, text: out.append(text))
    yield out
    notify.use_tray(None)


def _alert(n):
    return {"summary": f"p{n} did it", "why": ["because"], "payload": {"exe": f"p{n}"}}


def test_notifications_never_pile_up(sent):
    import notify

    for n in range(10):
        notify.interrupt(_alert(n))
        notify.interrupt(_alert(n))
    assert len(sent) == 4 and sent[0] == "p0 did it. Why: because."
    assert sent[-1].startswith("Several things")


def test_notifications_can_be_turned_off(sent):
    import notify
    import prefs

    prefs.save(notify=False)
    assert not notify.interrupt(_alert(1)) and not sent


@pytest.mark.parametrize("system", ["linux", "darwin"])
def test_outside_text_is_never_part_of_a_command(al, monkeypatch, system):
    import notify

    ran = []
    monkeypatch.setattr(notify.sys, "platform", system)
    monkeypatch.setattr(notify.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(notify.subprocess, "Popen", lambda cmd, **kw: ran.append((cmd, kw)))
    bad = '"; do shell script "x" --icon=$(id)'
    assert notify.send("T", bad)
    cmd, kw = ran[0]
    assert isinstance(cmd, list) and not kw.get("shell")
    assert "shell script" in cmd[-1] and not any("shell script" in part for part in cmd[:-1])


# --- Routes ---------------------------------------------------------------

@pytest.fixture
def client(tw, al):
    c = tw.app.test_client()
    c.get("/?boot=" + tw.create_boot_ticket(), headers=HOST)
    return c


def test_answer_and_undo_through_the_window(client, al):
    aid = al.process([row(intel=LISTED)], al.time.time())["alerts"][0]["id"]
    r = client.post("/api/alerts/known", json={"id": aid}, headers=HOST).get_json()
    assert r["ok"] and r["overview"]["state"] == "clear"
    r = client.post("/api/alerts/reopen", json={"id": aid}, headers=HOST).get_json()
    assert r["ok"] and r["overview"]["state"] == "act"
    assert client.post("/api/alerts/known", json={"id": "nope"}, headers=HOST).status_code == 404
    assert client.post("/api/alerts/upsert", json={"id": "x"}, headers=HOST).status_code == 404


def test_block_uses_the_alerts_own_address(client, al, monkeypatch):
    import firewall

    monkeypatch.setattr("firewall.unavailable", lambda: "")
    asked = []
    monkeypatch.setattr(firewall, "block_ip", lambda ip, minutes=None: asked.append((ip, minutes)) or {"ok": True})
    aid = al.process([row(intel=LISTED)], al.time.time())["alerts"][0]["id"]
    r = client.post("/api/alerts/block", json={"id": aid, "ip": "8.8.4.4", "minutes": 60}, headers=HOST)
    assert r.get_json()["overview"]["state"] == "clear"
    assert asked == [("8.8.4.4", 60)]
    r = client.post("/api/alerts/block", json={"id": aid, "ip": "1.1.1.1"}, headers=HOST)
    assert r.status_code == 409 and len(asked) == 1  # not the address the user was shown


def test_undo_lifts_the_block_that_was_made(client, al, monkeypatch):
    import firewall

    monkeypatch.setattr("firewall.unavailable", lambda: "")
    lifted = []
    monkeypatch.setattr(firewall, "unblock_ip", lambda ip: lifted.append(ip) or {"ok": True})
    signs = [("beacon", "medium"), ("exfil_ish", "medium")]
    aid = al.process([row(signals=signs)], al.time.time())["alerts"][0]["id"]
    al.mark_blocked(aid, "8.8.4.4", 60)
    al.process([row(signals=signs, remote_ip="9.9.9.9")], al.time.time())
    client.post("/api/alerts/unblock", json={"id": aid}, headers=HOST)
    assert lifted == ["8.8.4.4"]


def test_muted_alert_opens_again_when_it_gets_worse(al):
    aid = al.process([row(intel=SOFT_LISTED)], T0)["alerts"][0]["id"]
    al.mute(aid)
    assert al.process([row(intel=SOFT_LISTED)], T0 + 2)["state"] == "clear"
    assert al.process([row(intel=LISTED)], T0 + 4)["state"] == "act"


def test_refused_permission_leaves_the_alert_open(client, al, monkeypatch):
    import firewall

    monkeypatch.setattr("firewall.unavailable", lambda: "")
    monkeypatch.setattr(firewall, "block_ip", lambda ip, minutes=None: {"ok": False, "cancelled": True, "error": "no"})
    aid = al.process([row(intel=LISTED)], al.time.time())["alerts"][0]["id"]
    assert client.post("/api/alerts/block", json={"id": aid, "ip": "8.8.4.4"}, headers=HOST).status_code == 409
    assert al.open_alerts()[0]["id"] == aid


def test_choices_from_older_versions_are_brought_over(client):
    body = {"trust": [{"exe": "C:\\A.exe", "signer": "M"}, "junk", {}], "mute": ["mute|a|port:443", 5, "bad"]}
    r = client.post("/api/alert-rules/import", json=body, headers=HOST).get_json()
    assert r["added"] == {"trust": 1, "mute": 1}


def test_a_broken_check_never_says_all_clear(tw, al, monkeypatch):
    monkeypatch.setattr(al, "process", lambda rows: 1 / 0)
    monkeypatch.setattr(tw.connections, "collect_connections", lambda **kw: ([], False))
    assert tw.build_snapshot()["overview"]["state"] == "error"


# --- Blocking -------------------------------------------------------------

@pytest.mark.skipif(sys.platform != "win32", reason="Windows firewall")
def test_only_the_rule_script_asks_for_administrator(tw, monkeypatch):
    import firewall

    ran = []

    def run(cmd, **kw):
        ran.append(cmd)
        return types.SimpleNamespace(returncode=223, stdout="", stderr="")

    monkeypatch.setattr(firewall, "_is_admin", lambda: False)
    monkeypatch.setattr(firewall.subprocess, "run", run)
    done = firewall.block_ip("8.8.4.4", minutes=60)
    assert done["cancelled"] and "nothing was changed" in done["error"]
    assert "RunAs" in ran[0][-1] and "-EncodedCommand" in ran[0][-1]
    assert ".ps1" not in ran[0][-1]  # nothing elevated comes from a file someone could change
    assert len(ran[0][-1]) < 30000  # the longest command line Windows takes is 32767
    script = base64.b64decode(firewall._rule_command("apply", "8.8.4.4", 60)).decode("utf-16-le")
    assert "$RemoteAddress = '8.8.4.4'; $Minutes = 60; $OutboundOnly = $False" in script
    with pytest.raises(ValueError):
        firewall._rule_command("apply", "8.8.4.4'; calc")
    for bad in ("8.8.4.4'; calc", "8.8.4.4 -Name x", "fe80::1%1", "192.168.1.1", ""):
        assert not firewall.block_ip(bad)["ok"]
    assert len(ran) == 1


@pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("GITHUB_ACTIONS"),
    reason="changes the real firewall, so only on a throwaway test machine",
)
def test_windows_really_ends_a_timed_block(tw):
    import firewall

    ip = "203.0.113.9"

    def ps(command):
        done = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", command], capture_output=True, text=True, timeout=90,
        )
        return done.stdout.strip() + done.stderr.strip()

    def rules():
        return ps(f"@(Get-NetFirewallRule -DisplayName 'TrafficWatch-block-*-{ip}' -ErrorAction SilentlyContinue).Count")

    task = f"TrafficWatch-unblock-{ip}"
    assert firewall._change("apply", ip, 60) == {"ok": True}
    assert rules() == "2"
    assert ip in ps(f"(Get-NetFirewallRule -DisplayName 'TrafficWatch-block-out-{ip}' | Get-NetFirewallAddressFilter).RemoteAddress")
    ps(f"Start-ScheduledTask -TaskName '{task}'")  # now, instead of in an hour
    deadline = time.time() + 60
    while rules() != "0" and time.time() < deadline:
        time.sleep(1)
    assert rules() == "0"
    assert firewall._change("apply", ip, 60)["ok"] and firewall._change("clear", ip)["ok"]
    assert rules() == "0"
    assert ps(f"@(Get-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue).Count") == "0"
