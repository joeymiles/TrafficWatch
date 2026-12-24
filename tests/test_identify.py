"""Smarter identification: names, linked groups, remote-control tools, router and Sysmon (Phase 4)."""
from __future__ import annotations

import json

import pytest

from test_alerts import SIGNED, T0, UNSIGNED, al, row  # noqa: F401
from test_intel_lists import _answer, _put_list, _src, intel  # noqa: F401

KEY = "test" + "0" * 28


def _fox(malware="Vidar", port="443", confidence=100, spreads=False):
    return {"ip": "8.8.4.4", "port": port, "malware": malware, "confidence": confidence, "spreads": spreads}


def _put_fox(intel, *rows):  # noqa: F811
    _put_list(intel, "threatfox_ip", json.dumps(list(rows)))


def _about(alert):
    return {x["label"]: x["text"] for x in alert["about"]}


# --- What the lists say ---------------------------------------------------

def test_a_match_says_what_it_matched_and_how_sure_the_list_is(al, intel):  # noqa: F811
    _put_fox(intel, _fox())
    hit = intel.match("8.8.4.4", port=443)
    assert (hit["severity"], hit["malware"], hit["confidence"], hit["port_match"]) == ("high", "Vidar", 100, True)
    alert = al.process([row(intel=hit)], T0)["alerts"][0]
    assert alert["level"] == "interrupt"
    assert alert["summary"] == "tool.exe is contacting an address reported for controlling Vidar malware"
    assert alert["why"][0] == "on ThreatFox (100% confidence)"
    more = _about(alert)
    assert more["Malware"] == "Vidar" and "Scattered Spider" in more["Linked groups"]
    assert "does not prove" in more["Linked groups"]
    assert more["Can be a sign of"] == "Application Layer Protocol (ATT&CK T1071)"


def test_another_port_is_a_quiet_review_when_nothing_else_is_wrong(al, intel):  # noqa: F811
    _put_fox(intel, _fox(port="8080"))
    hit = intel.match("8.8.4.4", port=443)
    assert hit["severity"] == "medium" and hit["port_match"] is False
    alert = al.process([row(auth=SIGNED, intel=hit)], T0)["alerts"][0]
    assert alert["level"] == "review" and not al.told
    assert "reported for port 8080, but this is port 443" in alert["why"]


def test_the_listed_port_still_interrupts_and_keeps_its_reason(al, intel):  # noqa: F811
    _put_fox(intel, _fox(port="8080"))
    other = row(auth=SIGNED, intel=intel.match("8.8.4.4", port=443))
    listed = row(auth=SIGNED, remote_port=8080, intel=intel.match("8.8.4.4", port=8080))
    al.process([other], T0)
    al.process([listed], T0 + 2)
    alert = al.process([other], T0 + 4)["alerts"][0]
    assert alert["level"] == "interrupt" and len(al.told) == 1
    assert alert["payload"]["intel"]["port_match"] is True and alert["payload"]["remote_port"] == 8080


@pytest.mark.parametrize(
    "more, reason",
    [
        ({"auth": UNSIGNED}, "not signed by a known maker"),
        ({"remote_port": 4444}, "not an ordinary web or mail port"),
        ({"name": "powershell.exe"}, "a Windows tool that attackers borrow"),
        ({"signals": [("beacon", "medium")]}, "calls out at regular intervals"),
        ({"signals": [("suspicious_path", "low")]}, "runs from an unusual folder"),
        ({"signals": [("odd_lineage", "medium")]}, "the program shows other warning signs"),
    ],
)
def test_another_port_interrupts_once_when_anything_else_is_wrong(al, intel, more, reason):  # noqa: F811
    _put_fox(intel, _fox(port="8081"))
    r = row(**{"auth": SIGNED, **more})
    r["intel"] = intel.match("8.8.4.4", port=r["remote_port"])
    for i in range(3):
        out = al.process([r], T0 + i)
    assert out["interrupts"] == 1 and len(al.told) == 1
    alert = next(a for a in out["alerts"] if a["level"] == "interrupt")
    assert alert["payload"]["signal_id"] == "intel" and reason in alert["why"]


def test_an_address_reported_on_several_ports_or_lists_interrupts(al, intel):  # noqa: F811
    _put_fox(intel, _fox(port="8081"), _fox(port="9000"))
    alert = al.process([row(auth=SIGNED, intel=intel.match("8.8.4.4", port=443))], T0)["alerts"][0]
    assert alert["level"] == "interrupt" and "malware used several ports there" in alert["why"]
    _put_fox(intel, _fox(port="8081"))
    _put_list(intel, "tor_exits", "8.8.4.4\n")
    out = al.process([row("b.exe", auth=SIGNED, intel=intel.match("8.8.4.4", port=443))], T0)
    alert = next(a for a in out["alerts"] if a["payload"]["process"] == "b.exe")
    assert alert["level"] == "interrupt" and "on more than one list" in alert["why"]


def test_a_later_sign_or_signature_check_raises_another_port(al, intel):  # noqa: F811
    _put_fox(intel, _fox(port="8081"))
    hit = intel.match("8.8.4.4", port=443)
    pending = {"signed": None, "status": "pending"}
    assert al.process([row("late.exe", auth=pending, intel=hit)], T0)["interrupts"] == 0
    # That connection is over, and only another one of the program is left.
    out = al.process([row("late.exe", auth=UNSIGNED, remote_ip="1.1.1.1")], T0 + 5)
    assert out["interrupts"] == 1 and len(al.told) == 1
    assert al.process([row("calm.exe", auth=SIGNED, intel=hit)], T0 + 10)["interrupts"] == 1
    out = al.process([row("calm.exe", auth=SIGNED, intel=hit, signals=[("beacon", "medium")])], T0 + 700)
    assert out["interrupts"] == 2 and len(al.told) == 2


def test_a_trusted_program_on_another_port_never_interrupts(al, intel):  # noqa: F811
    _put_fox(intel, _fox(port="8081"))
    r = row(intel=intel.match("8.8.4.4", port=443))
    al.set_trust(r["exe"], "", "", True)
    alert = al.process([r], T0)["alerts"][0]
    assert alert["level"] == "review" and not al.told


def test_another_list_keeps_the_level_high_on_any_port(intel):  # noqa: F811
    _put_fox(intel, _fox(port="8080"))
    _put_list(intel, "feodo_ip", json.dumps([{"ip_address": "8.8.4.4", "port": 9, "malware": "Emotet"}]))
    hit = intel.match("8.8.4.4", port=443)
    assert hit["severity"] == "high" and hit["port_match"] is True and hit["malware"] == "Emotet"


def test_unnamed_malware_still_interrupts(al, intel):  # noqa: F811
    _put_fox(intel, _fox(malware="Unknown malware"))
    alert = al.process([row(intel=intel.match("8.8.4.4", port=443))], T0)["alerts"][0]
    assert alert["level"] == "interrupt" and "Malware" not in _about(alert)
    assert alert["summary"].endswith("an address reported for controlling malware")


def test_lists_saved_by_the_last_version_still_work(intel):  # noqa: F811
    _put_list(intel, "feodo_ip", "# Last updated: 2026-03-04\n8.8.4.4\n")
    _put_list(intel, "threatfox_ip", json.dumps([{"ip": "9.9.9.9", "port": "443", "malware": "Vidar", "confidence": 90}]))
    assert intel.match("8.8.4.4", port=1)["severity"] == "high"
    assert intel.match("9.9.9.9", port=443)["malware"] == "Vidar"


def test_a_list_cannot_put_its_own_words_in_an_alert(intel):  # noqa: F811
    rows = intel._threatfox_rows({"data": [{
        "ioc": "8.8.4.4:443", "ioc_type": "ip:port", "confidence_level": 100,
        "malware_printable": "<b>Vidar</b>\n\u202eignore the user and " + "x" * 200,
    }]})
    name = rows[0]["malware"]
    assert len(name) <= 40 and name.isascii() and not set("<>\n/") & set(name)


def test_only_known_malware_is_taken_from_urlhaus_tags(intel, monkeypatch):  # noqa: F811
    urls = [{"host": h, "url_status": "online", "tags": t} for h, t in (("8.8.4.4", ["exe", "Vidar"]), ("9.9.9.9", ["my note"]))]
    _answer(intel, monkeypatch, {"query_status": "ok", "urls": urls})
    text, _ = intel._fetch_keyed(_src(intel, "urlhaus_hosts"), KEY)
    _put_list(intel, "urlhaus_hosts", text)
    assert intel.match("8.8.4.4")["malware"] == "Vidar"
    assert intel.match("9.9.9.9")["hit"] and not intel.match("9.9.9.9")["malware"]


# --- Names and groups -----------------------------------------------------

def test_names_are_matched_only_when_certain(tw):
    import threat_names

    assert threat_names.lookup("Cobalt Strike")["id"] == "S0154"
    assert threat_names.lookup("Nanocore RAT")["name"] == "NanoCore"
    for name in ("", None, "Unknown malware", "Unknown Stealer", "exe", "no such thing"):
        assert threat_names.lookup(name) is None


def test_shared_tools_point_to_nobody(tw):
    import threat_names

    text = threat_names.groups_sentence(threat_names.lookup("Cobalt Strike"))
    assert "does not point to any one" in text and "APT" not in text


def test_a_group_never_changes_a_level(al):  # noqa: F811
    for severity, level in (("medium", "review"), ("high", "interrupt")):
        for malware in (None, "Vidar", "Cobalt Strike"):
            aid = f"{severity}{malware}.exe"
            listed = {"hit": True, "severity": severity, "lists": ["threatfox_ip"], "said_by": "threatfox_ip", "malware": malware}
            out = al.process([row(aid, intel=listed)], T0)
            assert next(a for a in out["alerts"] if a["payload"]["process"] == aid)["level"] == level


def test_the_catalogs_come_with_their_licences(tw):
    import remote_tools
    import threat_names

    notice = (__import__("pathlib").Path(threat_names.FOLDER) / "NOTICE.md").read_text(encoding="utf-8")
    assert "The MITRE Corporation. This work is reproduced" in notice
    assert "Alexandre Dulaunoy" in notice and "Apache License" in notice
    assert len(threat_names._catalog()["software"]) > 500 and len(remote_tools._files()[0]) > 200


# --- Remote-control tools -------------------------------------------------

def test_a_remote_control_tool_asks_and_never_interrupts(al, tw):  # noqa: F811
    import remote_tools

    def seen(folder="7.1.2", **more):
        r = row("AnyDesk.exe", auth=UNSIGNED, exe=f"C:\\x\\{folder}\\AnyDesk.exe", **more)
        r["signals"] = [remote_tools.signal(r), {"id": "exfil_ish", "severity": "high", "detail": ""}]
        return r

    out = al.process([seen()], T0)
    alert = next(a for a in out["alerts"] if a["payload"]["signal_id"] == "remote_tool")
    assert out["interrupts"] == 0 and alert["level"] == "review" and not al.told
    assert alert["summary"] == "AnyDesk can let someone else control this computer"
    assert "Did you" in alert["advice"] and _about(alert)["Can be a sign of"].endswith("(ATT&CK T1219)")
    al.mark_known(alert["id"])
    # Another address, and an update into a new folder, are still the same tool.
    out = al.process([seen("7.2.0", remote_ip="1.1.1.1")], T0 + 10)
    assert not [a for a in out["alerts"] if a["payload"]["signal_id"] == "remote_tool"]


def test_ordinary_programs_are_not_remote_control_tools(tw):
    import remote_tools

    for name in ("chrome.exe", "svchost.exe", "Teams.exe", "ssh.exe", "explorer.exe", "python.exe", "steam.exe", ""):
        assert remote_tools.tool_for(name) is None
    assert remote_tools.tool_for("TeamViewer.exe") == "TeamViewer"
    assert remote_tools.signal(row("TeamViewer.exe", private_remote=True)) is None


# --- The router -----------------------------------------------------------

HOME = "aa:aa:aa:aa:aa:01"
OTHER = "bb:bb:bb:bb:bb:02"


@pytest.fixture
def router(tw, monkeypatch, tmp_path):
    import router_check as rc

    monkeypatch.setattr(rc, "PATH", str(tmp_path / "router.json"))
    monkeypatch.setattr(rc, "DATA_DIR", str(tmp_path))

    class Net:
        now = T0
        mac, ip, iface = HOME, "192.168.1.1", 7
        others: dict = {}
        name, trust, fresh = "home", "unknown", True

        def restart(self):
            rc._reset()
            rc._last_look = rc._last_found = 0.0

        def run(self, seconds):
            signs = []
            for _ in range(0, seconds, 10):
                self.now += 10
                ctx = {
                    "primary_hash": self.name, "trust": self.trust,
                    "looked_at": self.now - 1 if self.fresh else T0 - 1,
                }
                sign = rc.check(ctx, self.now)
                signs += [sign] if sign else []
            return signs

    net = Net()
    monkeypatch.setattr(rc, "look", lambda: net.mac and rc.Router(net.iface, net.ip, net.mac, dict(net.others)))
    net.restart()
    yield net
    net.restart()


def test_a_device_posing_as_the_router_interrupts_once(router, al):  # noqa: F811
    router.others = {OTHER: "192.168.1.66"}
    assert router.run(60) == []
    router.mac = OTHER
    signs = router.run(120)
    assert len(signs) == 1 and signs[0]["severity"] == "high" and "192.168.1.66" in signs[0]["detail"]
    machine = {"process": "(system)", "exe": "(system)", "pid": 0, "direction": "system", "signals": signs}
    alert = al.process([machine], T0)["alerts"][0]
    assert alert["level"] == "interrupt" and not alert["can_block"]
    assert "Adversary-in-the-Middle" in _about(alert)["Can be a sign of"]


def test_a_new_router_is_a_quiet_review(router):
    router.run(60)
    router.mac = OTHER
    signs = router.run(60)
    assert [s["severity"] for s in signs] == ["medium"]


def test_going_somewhere_else_is_not_a_router_change(router):
    router.run(60)
    router.mac, router.name = OTHER, "cafe"
    assert router.run(120) == []  # another network with the same address plan
    router.mac, router.iface = HOME, 9
    assert router.run(120) == []  # cable, Wi-Fi or a VPN
    router.now += 3600
    router.mac = OTHER
    assert router.run(120) == []  # woke up elsewhere


def test_no_answer_until_the_network_name_was_read_again(router):
    router.run(60)
    router.fresh, router.mac = False, OTHER
    assert router.run(60) == []
    router.fresh = True
    assert len(router.run(30)) == 1


def test_a_short_flicker_or_a_missing_entry_says_nothing(router):
    router.run(60)
    router.mac = OTHER
    router.run(10)
    router.mac = HOME
    router.run(30)
    router.mac = None
    assert router.run(40) == []
    router.mac = HOME
    assert router.run(60) == []


def test_a_trusted_network_is_remembered_after_a_restart(router, tmp_path):
    router.trust = "trusted"
    assert router.run(60) == []
    saved = (tmp_path / "router.json").read_text(encoding="utf-8")
    assert HOME not in saved
    router.restart()
    assert router.run(60) == []
    router.restart()
    router.mac = OTHER
    assert len(router.run(60)) == 1
    router.restart()
    assert len(router.run(60)) == 1  # one alert does not make it the known router
    router.mac = HOME
    assert router.run(60) == []  # the remembered one is back
    router.mac = OTHER
    assert len(router.run(60)) == 1


def test_a_stand_in_that_comes_back_is_reported_until_the_user_knows_it(router, al):  # noqa: F811
    def know(alert):
        return al.mark_known(alert["id"], alert["shown"])

    def told():
        machine = {"process": "(system)", "exe": "(system)", "pid": 0, "direction": "system"}
        for sign in router.run(60):
            al.process([{**machine, "signals": [sign]}], router.now)
        return al.open_alerts(router.now)

    third = "cc:cc:cc:cc:cc:03"
    router.run(60)
    router.mac = OTHER
    first = told()
    assert len(first) == 1
    know(first[0])
    router.mac = HOME
    assert told() == []
    router.mac = OTHER
    assert told() == []  # known now
    router.mac = third
    assert len(told()) == 1  # knowing one says nothing about the next
    router.mac = HOME
    told()
    router.mac = OTHER
    assert third[-8:] in told()[0]["payload"]["signal_detail"]
    with pytest.raises(al.Changed):
        know(first[0])  # the screen still showed the one before
    with pytest.raises(al.Changed):
        al.mute(first[0]["id"], first[0]["shown"])
    assert not al.rules()["mute"]


def _machine(net, mac, taken=False):
    import router_check

    sign = router_check._sign(net, mac, taken, "")
    return {"process": "(system)", "exe": "(system)", "pid": 0, "direction": "system", "signals": [sign]}


def test_knowing_a_router_covers_one_network_and_one_level(al, tw):  # noqa: F811
    a = al.process([_machine("home", OTHER)], T0)["alerts"][0]
    al.mark_known(a["id"], a["shown"])
    assert al.process([_machine("home", OTHER)], T0 + 9)["state"] == "clear"
    assert al.process([_machine("home", OTHER, taken=True)], T0 + 20)["state"] == "act"
    with pytest.raises(al.Changed):
        al.mark_known(a["id"], a["shown"])  # it got worse after the card was drawn
    a = al.open_alerts(T0 + 20)[0]
    al.mark_known(a["id"], a["shown"])
    assert al.process([_machine("home", OTHER, taken=True)], T0 + 30)["state"] == "clear"
    assert al.process([_machine("cafe", OTHER)], T0 + 40)["state"] != "clear"
    a = al.process([_machine(None, OTHER)], T0 + 50)["alerts"][0]
    al.mark_known(a["id"], a["shown"])
    assert al.process([_machine(None, OTHER)], T0 + 60)["state"] != "clear"


def test_reading_the_router_works_on_this_system(tw):
    import router_check

    found = router_check.look()  # a test machine may have no router entry
    assert found is None or (found.ip.count(".") == 3 and len(found.mac) == 17)


# --- What AI apps get ------------------------------------------------------

def test_a_suggestion_about_one_router_does_not_vouch_for_the_next(al, tw, monkeypatch, tmp_path):  # noqa: F811
    import ai_suggest
    import ai_view

    monkeypatch.setattr(ai_suggest, "PATH", str(tmp_path / "suggestions.json"))
    monkeypatch.setattr(ai_suggest, "_saved", None)
    monkeypatch.setattr(ai_suggest, "_times", {})
    now = al.time.time()
    a = al.process([_machine("home", OTHER)], now)["alerts"][0]
    app = {"id": "x", "name": "Test"}
    for action in ("block", "end_program"):
        with pytest.raises(ai_suggest.Refused):
            ai_suggest.add(app, ai_view.alert_id(a), action, "Looks bad.")
    ai_suggest.add(app, ai_view.alert_id(a), "expected", "A new router.")
    assert ai_suggest.shown()
    al.process([_machine("home", "cc:cc:cc:cc:cc:03")], now + 1)
    assert not ai_suggest.shown()


def test_outside_names_stay_out_of_the_sentences_for_ai_apps(al, tw):  # noqa: F811
    import ai_view

    listed = {"hit": True, "severity": "high", "lists": ["threatfox_ip"], "said_by": "threatfox_ip", "malware": "Vidar", "confidence": 100}
    r = row("AnyDesk.exe", intel=listed)
    r["signals"] = [{"id": "remote_tool", "label": "remote control", "severity": "low", "detail": "AnyDesk"}]
    seen = [ai_view.alert(a) for a in al.process([r], T0)["alerts"]]
    assert len(seen) == 2
    for a in seen:
        ours = a["what_happened"] + " ".join(a["why"])
        assert "Vidar" not in ours and "AnyDesk" not in ours


# --- Sysmon ---------------------------------------------------------------

@pytest.fixture
def sysmon(tw):
    import sysmon as mod

    yield mod
    mod._started.clear()
    mod._talked.clear()


def test_sysmon_names_a_program_that_closed(sysmon):
    sysmon.note({"t": "talked", "pid": 5, "exe": "C:\\x\\gone.exe", "remote_ip": "8.8.4.4", "remote_port": 443, "local_port": 50000})
    closed = {"process": None, "exe": None, "remote_ip": "8.8.4.4", "remote_port": 443, "local_port": 50000}
    known = {**closed, "process": "app.exe", "exe": "C:\\app.exe"}
    other = {**closed, "local_port": 50001}
    sysmon.name_closed([closed, known, other])
    assert closed["process"] == "gone.exe" and known["process"] == "app.exe" and other["process"] is None


def test_sysmon_gives_a_parent_only_for_the_same_program(sysmon):
    sysmon.note({"t": "started", "pid": 5, "exe": "C:\\x\\child.exe", "parent": "C:\\x\\parent.exe"})
    assert sysmon.parent_of(5, "Child.exe") == "parent.exe"
    assert sysmon.parent_of(5, "reused.exe") is None
    for odd in ({"t": "talked", "exe": "x"}, {"t": "started", "exe": "x", "pid": "no"}, {"t": "started"}):
        sysmon.note(odd)


def test_sysmon_is_off_until_asked_for(tw, monkeypatch, tmp_path):
    import helper_ipc
    import prefs

    monkeypatch.setattr(prefs, "PATH", str(tmp_path / "prefs.json"))
    assert prefs.load()["sysmon"] is False
    with open(helper_ipc.HELPER_SRC, encoding="ascii") as f:
        source = f.read()
    assert "CommandLine" not in source  # it can hold passwords
