"""Threat lists: abuse.ch key handling, false-alarm filters, and old-list warnings."""
from __future__ import annotations

import io
import json
import os
import time
from urllib.error import HTTPError

import pytest

HOST = {"Host": "127.0.0.1:8767"}
KEY = "test" + "0" * 28  # made up; only has the right shape
DAY = 24 * 3600


@pytest.fixture
def intel(tw, tmp_path, monkeypatch):
    import intel as mod

    monkeypatch.setattr(mod, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(mod, "INTEL_DIR", str(tmp_path / "intel"))
    monkeypatch.setattr(mod, "META_PATH", str(tmp_path / "intel" / "meta.json"))
    monkeypatch.setattr(mod, "ABUSECH_KEY_PATH", str(tmp_path / "abusech.key"))
    for name, value in (
        ("_by_source", {}),
        ("_source_status", {}),
        ("_ips", set()),
        ("_cidrs", []),
        ("_domains", set()),
        ("_last_refresh_ok", None),
        ("_last_refresh_attempt", None),
    ):
        monkeypatch.setattr(mod, name, value)
    monkeypatch.setattr(mod, "_fetch_text", lambda url, limit=0: (None, "offline"))
    return mod


@pytest.fixture
def client(tw, intel, monkeypatch):
    monkeypatch.setattr(tw, "_start_intel_refresh", lambda: {"ok": True})
    c = tw.app.test_client()
    assert c.get("/?boot=" + tw.create_boot_ticket(), headers=HOST).status_code == 302
    return c


def _src(intel, sid):
    return next(s for s in intel.SOURCES if s["id"] == sid)


def _put_list(intel, sid, text, age_days=0.0):
    os.makedirs(intel.INTEL_DIR, exist_ok=True)
    with open(intel._cache_path(sid), "w", encoding="utf-8") as f:
        f.write(text)
    meta = intel._load_meta()
    meta.setdefault("sources", {})[sid] = {"fetched_at": time.time() - age_days * DAY}
    intel._save_meta(meta)
    intel._rebuild_indexes()


def _state(intel, sid):
    return next(s for s in intel.status()["sources"] if s["id"] == sid)["state"]


def _answer(intel, monkeypatch, reply, seen=None):
    def fake_open(req):
        if seen is not None:
            seen.append(req)
        return io.BytesIO(json.dumps(reply).encode())

    monkeypatch.setattr(intel, "_open_keyed", fake_open)


# --- the key -----------------------------------------------------------------


def test_key_is_sent_in_a_header_and_never_in_the_address(intel, monkeypatch):
    seen = []
    _answer(intel, monkeypatch, {"query_status": "ok", "data": [], "urls": []}, seen)
    for sid in ("threatfox_ip", "urlhaus_hosts"):
        text, err = intel._fetch_keyed(_src(intel, sid), KEY)
        assert (text, err) == ("[]", None)
    assert len(seen) == 2
    for req in seen:
        assert KEY not in req.full_url
        assert req.get_header("Auth-key") == KEY
        assert req.full_url.startswith("https://")


def test_key_does_not_follow_a_redirect(intel):
    assert intel._NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere") is None


@pytest.mark.parametrize("code", [401, 403])
def test_refused_key_gives_a_plain_reason(intel, monkeypatch, code):
    def refuse(req):
        raise HTTPError(req.full_url, code, "no", {}, None)

    monkeypatch.setattr(intel, "_open_keyed", refuse)
    text, err = intel._fetch_keyed(_src(intel, "threatfox_ip"), KEY)
    assert text is None
    assert err == "abuse.ch did not accept the key"


def test_no_key_means_no_request(intel, monkeypatch):
    def fail(req):
        raise AssertionError("asked abuse.ch without a key")

    monkeypatch.setattr(intel, "_open_keyed", fail)
    intel.refresh(force=True)
    assert _state(intel, "threatfox_ip") == "needs_key"
    assert _state(intel, "urlhaus_hosts") == "needs_key"


def test_saving_the_key_never_returns_it(client, intel):
    r = client.post("/api/intel/key", json={"key": KEY}, headers=HOST)
    assert r.status_code == 200
    assert intel.abusech_key() == KEY
    pages = [r.get_data(as_text=True)]
    pages += [client.get(p, headers=HOST).get_data(as_text=True) for p in ("/api/intel", "/api/intel/status", "/")]
    assert all(KEY not in page for page in pages)
    assert client.get("/api/intel/status", headers=HOST).get_json()["key_set"] is True
    if os.name != "nt":
        assert os.stat(intel.ABUSECH_KEY_PATH).st_mode & 0o077 == 0


def test_removing_the_key(client, intel):
    intel.save_abusech_key(KEY)
    r = client.post("/api/intel/key", json={"remove": True}, headers=HOST)
    assert r.get_json() == {"ok": True, "key_set": False}
    assert not os.path.exists(intel.ABUSECH_KEY_PATH)


@pytest.mark.parametrize("body", [{}, [], {"key": ""}, {"key": 5}, {"key": "short"}, {"key": KEY + "\r\nX: y"}])
def test_bad_keys_are_refused(client, intel, body):
    assert client.post("/api/intel/key", json=body, headers=HOST).status_code == 400
    assert intel.abusech_key() is None


def test_key_route_needs_a_session(tw, intel):
    r = tw.app.test_client().post("/api/intel/key", json={"key": KEY}, headers=HOST)
    assert r.status_code == 401
    assert intel.abusech_key() is None


def test_log_hides_the_key(tw):
    import applog

    for line in (f"Auth-Key: {KEY}", f"{{'Auth-Key': '{KEY}'}}", f'"auth-key":"{KEY}"'):
        assert KEY not in applog.redact(line)


# --- fewer false alarms ------------------------------------------------------


def _fox(ioc, confidence=100, kind="ip:port"):
    return {"ioc": ioc, "ioc_type": kind, "confidence_level": confidence, "malware_printable": "Test"}


def test_threatfox_keeps_only_confident_public_addresses(intel):
    rows = intel._threatfox_rows(
        {
            "data": [
                _fox("8.8.4.4:443"),
                _fox("9.9.9.9:443", confidence=50),
                _fox("192.168.1.5:80"),
                _fox("evil.example", kind="domain"),
                _fox("not-an-address:1"),
                _fox("1.1.1.1:53", confidence="odd"),
                "junk",
            ]
        }
    )
    assert [(r["ip"], r["port"]) for r in rows] == [("8.8.4.4", "443")]


def _haus(host, dbl="not listed", surbl="not listed", status="online"):
    return {"host": host, "url_status": status, "blacklists": {"spamhaus_dbl": dbl, "surbl": surbl}}


def test_urlhaus_never_blames_ordinary_sites(intel, monkeypatch):
    reply = {
        "query_status": "ok",
        "urls": [
            _haus("github.com"),
            _haus("files.example.org", dbl="abused_legit_malware", surbl="listed"),
            _haus("gone.example", dbl="phishing_domain", status="offline"),
            _haus("bad.example", dbl="botnet_cc_domain"),
            _haus("worse.example", surbl="listed"),
            _haus("8.8.4.4"),
            _haus("10.0.0.7"),
        ],
    }
    _answer(intel, monkeypatch, reply)
    text, err = intel._fetch_keyed(_src(intel, "urlhaus_hosts"), KEY)
    assert err is None
    _put_list(intel, "urlhaus_hosts", text)
    assert intel.match("93.184.215.14", "raw.github.com")["hit"] is False
    assert intel.match("93.184.215.14", "files.example.org")["hit"] is False
    assert intel.match("93.184.215.14", "gone.example")["hit"] is False
    assert intel.match("93.184.215.14", "cdn.bad.example")["lists"] == ["urlhaus_hosts"]
    assert intel.match("93.184.215.14", "worse.example")["hit"] is True
    assert intel.match("8.8.4.4")["hit"] is True


@pytest.mark.parametrize("reply", [[], {"query_status": "illegal"}, {"query_status": "ok", "data": "x"}])
def test_odd_replies_do_not_crash(intel, monkeypatch, reply):
    _answer(intel, monkeypatch, reply)
    text, err = intel._fetch_keyed(_src(intel, "threatfox_ip"), KEY)
    assert text == "[]" or err


# --- old lists ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("age", "state", "hit"),
    [(0, "ok", True), (4, "stale", True), (31, "expired", False)],
)
def test_old_lists_are_flagged_then_dropped(intel, age, state, hit):
    _put_list(intel, "tor_exits", "8.8.4.4\n", age_days=age)
    assert _state(intel, "tor_exits") == state
    assert intel.match("8.8.4.4")["hit"] is hit


def test_one_good_list_does_not_hide_the_failed_ones(intel, monkeypatch):
    monkeypatch.setattr(
        intel,
        "_fetch_text",
        lambda url, limit=0: ("8.8.4.4\n", None) if "torproject" in url else (None, "HTTP 410"),
    )
    intel.refresh(force=True)
    assert _state(intel, "tor_exits") == "ok"
    assert _state(intel, "spamhaus_drop") == "missing"
    keyless = sum(not s.get("needs_key") for s in intel.SOURCES)
    assert intel.lists_needing_attention() == keyless - 1


def test_failed_update_keeps_the_saved_list(intel):
    _put_list(intel, "tor_exits", "8.8.4.4\n", age_days=1)
    intel.refresh(force=True)
    assert intel.match("8.8.4.4")["hit"] is True


def test_publisher_date_is_read_from_the_list(intel):
    _put_list(intel, "feodo_ip", "# Last updated: 2026-03-04 14:28:39 UTC #\n8.8.4.4\n")
    row = next(s for s in intel.status()["sources"] if s["id"] == "feodo_ip")
    assert row["published"] == "2026-03-04"


def test_offline_retries_are_spaced_out(intel, monkeypatch):
    now = time.time()
    assert intel._refresh_due(now)
    monkeypatch.setattr(intel, "_last_refresh_attempt", now - 60)
    assert not intel._refresh_due(now)
    monkeypatch.setattr(intel, "_last_refresh_attempt", now - 31 * 60)
    assert intel._refresh_due(now)


def test_lists_live_in_the_data_folder_the_uninstaller_clears(tw):
    import intel as mod

    assert os.path.dirname(mod.INTEL_DIR) == tw._DATA_DIR


def test_downloads_check_certificates_with_the_extra_roots(intel):
    import ssl

    ctx = intel._tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname
    names = [str(c["subject"]) for c in ctx.get_ca_certs()]
    assert any("SwissSign" in n for n in names)


def test_certificate_failure_gives_a_plain_reason(intel, monkeypatch):
    import ssl
    from urllib.error import URLError

    def refuse(req):
        raise URLError(ssl.SSLCertVerificationError(1, "unable to get local issuer certificate"))

    monkeypatch.setattr(intel, "_open_keyed", refuse)
    text, err = intel._fetch_keyed(_src(intel, "urlhaus_hosts"), KEY)
    assert text is None
    assert err == "could not verify the site's security certificate"


def test_saved_key_clears_the_add_a_key_note_at_once(intel):
    intel._rebuild_indexes()
    assert _state(intel, "threatfox_ip") == "needs_key"
    assert intel.save_abusech_key(KEY)
    assert _state(intel, "threatfox_ip") == "missing"


def test_key_saved_during_a_refresh_is_used(intel, monkeypatch):
    used = []

    def text(url, limit=0):
        intel.save_abusech_key(KEY)
        return None, "offline"

    monkeypatch.setattr(intel, "_fetch_text", text)
    monkeypatch.setattr(intel, "_fetch_keyed", lambda src, key: (used.append(src["id"]), (None, "offline"))[1])
    monkeypatch.setattr(intel, "SOURCES", sorted(intel.SOURCES, key=lambda s: not s.get("needs_key")))
    intel.refresh(force=True)
    assert sorted(used) == ["threatfox_ip", "urlhaus_hosts"]
