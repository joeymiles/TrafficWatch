"""Where an installed copy keeps its files, and how it is removed."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_a_copy_in_its_own_folder_keeps_data_next_to_the_app(tw):
    import paths

    assert not paths.INSTALLED
    assert Path(paths.DATA_DIR) == Path(paths.APP_DIR).parent / "data"


@pytest.mark.parametrize("platform, name, env, end", [
    ("win32", "nt", {"LOCALAPPDATA": "/home/x/local"}, "local/TrafficWatch"),
    ("darwin", "posix", {}, "Library/Application Support/TrafficWatch"),
    ("linux", "posix", {}, ".local/share/trafficwatch"),
    ("linux", "posix", {"XDG_DATA_HOME": "relative"}, ".local/share/trafficwatch"),
])
def test_an_installed_copy_keeps_data_in_the_user_folder(tw, monkeypatch, platform, name, env, end):
    import paths

    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(paths.sys, "platform", platform)
    monkeypatch.setattr(paths, "os", _Os(name))
    assert paths._data_dir(True).replace("\\", "/").endswith("/" + end)


class _Os:
    """The os module, saying it is another system."""

    def __init__(self, name):
        self.name = name

    def __getattr__(self, key):
        return getattr(os, key)


def test_an_installed_copy_opens_its_own_uninstaller(tw, monkeypatch, tmp_path):
    import paths
    import tw_ai

    started = []
    monkeypatch.setattr(paths, "INSTALLED", True)
    monkeypatch.setattr(paths, "UNINSTALLER", str(tmp_path / "unins000.exe"))
    monkeypatch.setattr(tw_ai.os, "name", "nt")
    monkeypatch.setattr(tw_ai.subprocess, "Popen", lambda cmd, **kw: started.append(cmd))
    assert tw_ai.uninstall() == 0
    assert started == [[str(tmp_path / "unins000.exe")]]


@pytest.mark.skipif(sys.platform != "win32", reason="uses Windows PowerShell")
def test_the_installed_cleanup_refuses_a_folder_that_is_not_installed(tw):
    import paths

    done = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         os.path.join(paths.APP_DIR, "uninstall.ps1"), "-Installed", "-DeleteData"],
        capture_output=True, text=True, timeout=120)
    assert done.returncode == 1
    assert "Refusing to uninstall" in done.stdout


@pytest.fixture
def geo(tw, monkeypatch, tmp_path):
    import geoip_lookup

    for name, value in {"_reader": None, "_download": None, "_download_failed": False, "_allow_download": True, "_cache": {},
                        "DATA_DIR": tmp_path, "GEO_SKIP_PATH": tmp_path / "geo.skip",
                        "MMDB_PATH": tmp_path / "map.mmdb"}.items():
        monkeypatch.setattr(geoip_lookup, name, value)
    return geoip_lookup


def test_map_data_downloads_only_after_a_yes(geo, monkeypatch):
    asked = []
    monkeypatch.setattr(geo, "download_dbip_lite", lambda: (asked.append(1), (False, "no network"))[1])
    geo.GEO_SKIP_PATH.write_text("skipped")
    geo.init_geo()
    assert not asked and geo.map_state() == "missing"
    geo.accept_download()
    geo._download.join(5)
    assert asked and geo.map_state() == "failed"
    assert not geo.GEO_SKIP_PATH.exists()


def test_map_data_that_arrives_later_fills_in_earlier_addresses(geo, monkeypatch):
    def arrive():
        monkeypatch.setattr(geo, "_reader", object())
        return True, "ok"

    monkeypatch.setattr(geo, "download_dbip_lite", lambda: (True, "ok"))
    monkeypatch.setattr(geo, "open_reader", arrive)
    geo._cache.update({"203.0.113.9": {"source": "miss"}, "10.0.0.1": {"source": "private"}})
    geo.start_download()
    geo._download.join(5)
    assert geo.map_state() == "ready"
    assert list(geo._cache) == ["10.0.0.1"]


def test_only_plain_addresses_reach_the_administrator_script(tw, monkeypatch, tmp_path):
    import unix_firewall as fw

    bad = "fe80::1%';touch /tmp/x;'"
    for script in (fw.mac_script, fw.nft_script):
        with pytest.raises(ValueError):
            script("remove", bad)
    monkeypatch.setattr(fw, "PATH", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(fw, "_boot", lambda: "now")
    kept = {"until": None, "outbound_only": False}
    Path(fw.PATH).write_text(json.dumps({"boot": "now", "blocks": {bad: kept, "nonsense": kept, "203.0.113.9": kept}}))
    assert list(fw.blocks()) == ["203.0.113.9"]


def test_removing_the_mac_app_ends_its_blocks_with_one_question(tw, monkeypatch):
    import unix_firewall as fw

    asked = []
    monkeypatch.setattr(fw, "_ask_mac", lambda script, text: asked.append(script) or subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(fw, "blocks", lambda: {})
    assert fw.clear_all() and not asked
    monkeypatch.setattr(fw, "blocks", lambda: {"203.0.113.9": {}, "2001:db8::1": {}})
    assert fw.clear_all() and len(asked) == 1
    assert "203_0_113_9" in asked[0] and "2001_db8__1" in asked[0]

    def refuse(script, text):
        raise fw.Cancelled

    monkeypatch.setattr(fw, "_ask_mac", refuse)
    assert not fw.clear_all()
