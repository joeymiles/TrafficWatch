"""The same threats on Windows, macOS and Linux, and what each system says about them (Phase 6)."""
from __future__ import annotations

import hashlib
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

from test_alerts import LISTED, al  # noqa: F401  (al is a fixture)

WINDOWS, MAC, LINUX = sys.platform == "win32", sys.platform == "darwin", sys.platform.startswith("linux")
unix_only = pytest.mark.skipif(WINDOWS, reason="macOS and Linux")
runner_only = pytest.mark.skipif(
    WINDOWS or os.environ.get("GITHUB_ACTIONS") != "true",
    reason="changes the real firewall, so only on a throwaway test machine",
)

_CALLER = r"""
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
  struct sockaddr_in a, any;
  memset(&a, 0, sizeof a);
  memset(&any, 0, sizeof any);
  a.sin_family = any.sin_family = AF_INET;
  a.sin_port = htons(atoi(argv[1]));
  a.sin_addr.s_addr = inet_addr("127.0.0.1");
  int out = socket(AF_INET, SOCK_STREAM, 0), wait = socket(AF_INET, SOCK_STREAM, 0);
  bind(wait, (struct sockaddr *)&any, sizeof any);
  listen(wait, 1);
  if (connect(out, (struct sockaddr *)&a, sizeof a)) return 1;
  write(1, "up\n", 3);
  sleep(120);
  return 0;
}
"""
_CALLER_PY = (
    "import socket,sys,time\n"
    "w=socket.socket(); w.bind(('0.0.0.0',0)); w.listen()\n"
    "s=socket.create_connection(('127.0.0.1',int(sys.argv[1])))\n"
    "print('up',flush=True); time.sleep(120)\n"
)


def _build(folder: Path) -> list[str]:
    """A program that nobody signed, in a folder for temporary files."""
    if WINDOWS:
        base = Path(sys.base_prefix)
        for f in [*base.glob("python*.dll"), *base.glob("vcruntime*.dll")]:
            shutil.copy(f, folder)
        shutil.copy(base / "python.exe", folder / "updater.exe")
        with open(folder / "updater.exe", "ab") as f:
            f.write(b"changed")  # so the Python signature no longer fits
        return [str(folder / "updater.exe"), "-c", _CALLER_PY]
    if not shutil.which("cc"):
        pytest.skip("no C compiler")
    (folder / "c.c").write_text(_CALLER)
    subprocess.run(["cc", "-w", "-o", str(folder / "updater"), str(folder / "c.c")], check=True)
    return [str(folder / "updater")]


@pytest.fixture(scope="module")
def intruder(tmp_path_factory):
    import tempfile

    folder = Path(tempfile.mkdtemp(prefix="tw-intruder-", dir=None if WINDOWS or MAC else "/tmp")).resolve()
    with socket.create_server(("127.0.0.1", 0)) as server:
        env = {**os.environ, "PYTHONHOME": sys.base_prefix} if WINDOWS else None
        child = subprocess.Popen([*_build(folder), str(server.getsockname()[1])], stdout=subprocess.PIPE, env=env)
        try:
            assert child.stdout.readline().strip() == b"up"
            yield child, server.getsockname()[1]
        finally:
            child.kill()
            child.wait()
            shutil.rmtree(folder, ignore_errors=True)


def _seen(child, port, monkeypatch):
    """What the app says about the program, with its connection moved to an outside address."""
    import connections
    import signals

    exe = psutil.Process(child.pid).exe()
    monkeypatch.setattr(signals, "_auth_allowed", True, raising=False)
    end = time.time() + 60
    while (signals.get_authenticode(exe) or {}).get("status") in (None, "checking", "timeout") and time.time() < end:
        time.sleep(0.2)
    rows, _ = connections.collect_connections(include_udp=True)
    mine = [r for r in rows if r["pid"] == child.pid]
    call = next(r for r in mine if r["remote_port"] == port)
    assert call["process"] == ("updater.exe" if WINDOWS else "updater") and call["direction"] == "outbound"
    call.update(remote_ip="8.8.4.4", remote_port=443, private_remote=False)
    listen = next(r for r in mine if r["direction"] == "listen")
    return call, listen


def _signs(row):
    return {s["id"] for s in row["signals"]}


def test_program_without_a_maker_in_a_temporary_folder(al, intruder, monkeypatch):  # noqa: F811
    import signals

    call, _ = _seen(*intruder, monkeypatch)
    monkeypatch.setattr(signals, "_beacon_flagged_remotes", lambda current, now: {("8.8.4.4", 443)})
    call = signals.attach_signals([call])[0]
    assert "beacon" in _signs(call) and _signs(call) & {"suspicious_path", "combined_threat"}
    import alerts

    assert alerts.signature(call["authenticode"]) == "unsigned"
    now = al.process([call], time.time())
    assert now["state"] == "act" and now["interrupts"] == 1 and len(al.told) == 1


def test_program_that_calls_a_listed_address(al, intruder, monkeypatch):  # noqa: F811
    import signals

    call, _ = _seen(*intruder, monkeypatch)
    now = al.process(signals.attach_signals([{**call, "intel": LISTED}]), time.time())
    assert now["interrupts"] == 1


def test_program_that_starts_to_wait_for_connections(al, intruder, monkeypatch):  # noqa: F811
    import signals

    call, listen = _seen(*intruder, monkeypatch)
    monkeypatch.setattr(signals, "_listeners_primed", True)
    monkeypatch.setattr(signals, "_known_listeners", set())
    monkeypatch.setattr(signals, "_LOCAL_EPHEMERAL_MIN", 65536)  # its port is a random one here
    listen["local_port"] = 4444
    assert "new_listener" in _signs(signals.attach_signals([listen])[0])


def test_rare_and_many_lookups_need_no_windows(tw):
    import program_names

    chrome = "chrome.exe" if WINDOWS else "Google Chrome Helper" if MAC else "chrome"
    assert program_names.is_browser({"process": chrome, "exe": "/opt/x/" + chrome})
    assert not program_names.is_browser({"process": "updater", "exe": "/opt/x/updater"})


def test_remote_control_tool_is_known_by_its_name_here(tw):
    import remote_tools

    name = "AnyDesk.exe" if WINDOWS else "AnyDesk"
    assert remote_tools.tool_for(name)


# --- What the systems answer ----------------------------------------------

NETTOP = """\
time,,interface,state,bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,rtt_avg,rcvsize,tx_win,tc_class,tc_mgt,cc_algo,P,C,R,W,arch,
08:23:50.833287,apsd.144,,,24940,158481,0,0,0,,,,,,,,,,,,
08:23:50.833001,tcp6 2001:db8::3acb.59344<->2a01:b740:a42:10c::c.5223,en1,Established,24940,158481,0,0,0,1.0 ms,1,2,BE,-,cubic,-,-,-,-,so,
08:23:50.833100,Some App 1.5.4102,,,1,2,0,0,0,,,,,,,,,,,,
08:23:50.833101,tcp4 192.168.1.5:58993<->17.1.2.3:443,en1,TimeWait,7,8,0,0,0,1.0 ms,1,2,BE,-,cubic,-,-,-,-,so,
08:23:50.833102,quic6 2001:db8::1.5555<->2a01::2.443,en1,,7,8,0,0,0,1.0 ms,1,2,BE,-,cubic,-,-,-,-,so,
08:23:50.833103,udp4 *:*<->*:*,,,0,0,0,0,0,,1,,,,,,,,,so,
a name with
a line break.99,,,1,2,
08:23:50.833104,tcp4 *:22<->*:*,en1,Listen,0,0,0,0,0,,1,,,,,,,,,so,
"""


def test_mac_list_of_every_program(tw):
    import unix_sockets

    a, b, c, d = unix_sockets.parse_nettop(NETTOP)
    assert (a.name, a.pid, a.laddr, a.raddr, a.status) == (
        "apsd", 144, ("2001:db8::3acb", 59344), ("2a01:b740:a42:10c::c", 5223), "ESTABLISHED")
    assert (b.name, b.pid, b.status, b.received, b.sent) == ("Some App 1.5", 4102, "TIME_WAIT", 7, 8)
    assert c.type == socket.SOCK_DGRAM and c.raddr == ("2a01::2", 443)
    # Still shown, and not blamed on the program before it.
    assert (d.pid, d.name, d.laddr[1], d.status) == (None, None, 22, "LISTEN")


@unix_only
def test_every_socket_of_this_computer_is_listed(tw, intruder):
    import connections

    rows, limited = connections.collect_connections(include_udp=True)
    assert rows and not limited
    assert any(r["pid"] == intruder[0].pid for r in rows)


def test_a_program_cannot_name_itself_after_another(tw):
    import unix_sockets as u

    row = "08:23:50.833101,tcp4 1.2.3.4:5<->17.1.2.3:443,en1,Established,7,8,0,0,0,,,,,,,,,,,,\n"
    tail = ".4102,,,1,2,0,0,0,,,,,,,,,,,,\n"
    for name in ("x\n08:23:50.833287,launchd.1,,,", "launchd.1,,,", "launchd.1,,,1,2"):
        found = u.parse_nettop(f"08:23:50.833100,{name}{tail}{row}")
        assert [s.pid for s in found] == [4102]
    line = ("tcp4       0      0  1.2.3.4.5              17.1.2.3.443           ESTABLISHED         7            8  "
            "131072  131768           launchd:1 00102 x:4102  00102 00000000 0000000000000000\n")
    assert [s.pid for s in u.parse_netstat(line)] == [4102]


def test_only_services_of_the_system_vouch_for_a_name(tw):
    import signals
    import unix_sockets as u

    line = "udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* ino:1 sk:1 cgroup:{} <->\n"
    real = line.format("/system.slice/avahi-daemon.service")
    fake = line.format("/user.slice/user-1000.slice/user@1000.service/app.slice/avahi-daemon.service")
    names = lambda text: [v["service"] for v in u.parse_ss(text).values()]  # noqa: E731
    assert names(real) == ["avahi-daemon"] and names(fake) == [None] and names(real + real) == [None]
    for below in ("evil.scope/avahi-daemon.service", "evil.service/avahi-daemon.service"):
        assert names(line.format("/system.slice/" + below)) != ["avahi-daemon"]
    if not WINDOWS:
        row = {"process": "avahi-daemon", "local_ip": "0.0.0.0", "exe": None}
        assert not signals._skip_new_listener(row, None, 4444)
        assert signals._skip_new_listener({**row, "system_service": True}, None, 4444)
        signed = {"signed": True, "publisher": "Apple" if MAC else "avahi-daemon package"}
        genuine = {**row, "exe": "/usr/sbin/avahi-daemon"}
        assert signals._skip_new_listener(genuine, 77, 4444, signed)
        assert not signals._skip_new_listener(genuine, 77, 4444, {"signed": False})
        assert not signals._skip_new_listener({**row, "exe": "/usr/bin/python3.12"}, 77, 4444, signed)
        if MAC:
            assert not signals._skip_new_listener(genuine, 77, 4444, {**signed, "publisher": "Some Maker"})
        assert not signals._skip_new_listener({**row, "process": "svchost.exe"}, 77, 4444)


@pytest.mark.skipif(not LINUX, reason="only Linux lets a program rename itself like this")
def test_a_script_that_calls_itself_after_a_system_program_is_noticed(tw, monkeypatch):
    import connections
    import signals

    script = (
        "import ctypes,socket,sys,time\n"
        "ctypes.CDLL(None).prctl(15, b'cupsd', 0, 0, 0)\n"
        "s=socket.socket(); s.bind(('0.0.0.0',0)); s.listen(); print('up',flush=True); time.sleep(60)\n"
    )
    child = subprocess.Popen(["/usr/bin/python3", "-c", script], stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline().strip() == b"up"
        rows, _ = connections.collect_connections(include_udp=True)
        mine = next(r for r in rows if r["pid"] == child.pid)
        assert mine["process"] == "cupsd"
        monkeypatch.setattr(signals, "get_authenticode", lambda path, enqueue=True: {
            "signed": True, "status": "Valid", "publisher": "python3 package", "kind": "package"})
        monkeypatch.setattr(signals, "_listeners_primed", True)
        monkeypatch.setattr(signals, "_known_listeners", set())
        monkeypatch.setattr(signals, "_LOCAL_EPHEMERAL_MIN", 65536)
        assert "new_listener" in _signs(signals.attach_signals([mine])[0])
    finally:
        child.kill()
        child.wait()


@unix_only
def test_a_borrowed_browser_name_buys_nothing(tw):
    import doh_detect
    import program_names

    name = "firefox" if LINUX else "Google Chrome Helper"
    row = {"process": name, "exe": "/usr/bin/python3.12", "remote_ip": "1.1.1.1", "remote_port": 443}
    assert not program_names.is_browser(row) and not program_names.is_browser({**row, "exe": None})
    assert doh_detect.attach_doh_signals([dict(row)])[0].get("doh_flag")
    assert not doh_detect.attach_doh_signals([{**row, "exe": "/opt/x/" + name}])[0].get("doh_flag")
    # A name cannot hide a tool either.
    assert program_names.is_any({"process": "cupsd", "exe": "/usr/bin/bash"}, program_names.BORROWED_TOOLS)


@unix_only
def test_swapping_the_file_does_not_hide_a_program(tw, monkeypatch):
    import signals
    import unix_sign

    folder = Path("/tmp") / f"tw-swap-{os.getpid()}"
    folder.mkdir()
    child = None
    try:
        with socket.create_server(("127.0.0.1", 0)) as server:
            child = subprocess.Popen([*_build(folder), str(server.getsockname()[1])], stdout=subprocess.PIPE)
            child.stdout.readline()
            path = str(folder / "updater")
            os.unlink(path)
            shutil.copy("/usr/bin/curl" if MAC else "/bin/bash", path)
            on_disk = unix_sign.check(path, 20)
            assert on_disk["signed"] is MAC
            assert signals.is_unsigned(signals._of_running(child.pid, path, on_disk))
            if not MAC:
                shown = signals._hash_of_running(child.pid, path)["sha256"]
                assert shown == hashlib.sha256(Path(f"/proc/{child.pid}/exe").read_bytes()).hexdigest()
                assert shown != hashlib.sha256(Path(path).read_bytes()).hexdigest()
            os.unlink(path)
            assert MAC or signals.is_unsigned(signals._of_running(child.pid, path, {"status": "missing"}))
    finally:
        if child:
            child.kill()
            child.wait()
        shutil.rmtree(folder, ignore_errors=True)


@pytest.mark.skipif(not MAC, reason="macOS")
def test_genuine_running_program_stays_signed(tw):
    import unix_sign

    running = unix_sign.mac_running(1, "/sbin/launchd")
    assert running["signed"] is True and running["publisher"] == "Apple"
    assert unix_sign.check("/sbin/launchd", 20)["publisher"] == "Apple"


def test_linux_lookups(tw):
    import unix_dns

    good = ('{"state":"success","question":[{"class":1,"type":28,"name":"example.com"}],"answer":'
            '[{"rr":{"key":{"class":1,"type":1,"name":"example.com"},"address":[172,66,147,243]},"ifindex":2}]}')
    event = unix_dns.parse(good)
    assert event["name"] == "example.com" and event["results"] == ["172.66.147.243"] and not event["nxdomain"]
    missing = '{"state":"rcode-failure","rcode":3,"question":[{"class":1,"type":1,"name":"nope.example"}]}'
    assert unix_dns.parse(missing)["nxdomain"] is True
    for bad in ("", "{}", "[]", '{"question":[]}', '{"question":[{"type":12,"name":"x"}]}'):
        assert unix_dns.parse(bad) is None


def test_settings_of_macos_and_linux(tw):
    import unix_settings as s

    dns = """DNS configuration

resolver #1
  nameserver[0] : 9.9.9.9
  if_index : 13 (en1)

resolver #2
  domain   : local

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 1.1.1.1
"""
    assert s.parse_scutil_dns(dns) == [{"alias": "default", "servers": ["9.9.9.9"]}]
    assert s.parse_scutil_proxy("<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 80\n  HTTPProxy : a:b@evil\n}") == "HTTP=evil:80"
    assert s.parse_scutil_proxy("<dictionary> {\n  FTPPassive : 1\n}") == "none"
    assert s.parse_resolvectl_dns("Global: 9.9.9.9\nLink 2 (eth0): 1.1.1.1 fe80::1\nLink 3 (docker0): 8.8.8.8\nLink 4 (wlan0):") == [
        {"alias": "all networks", "servers": ["9.9.9.9"]}, {"alias": "eth0", "servers": ["1.1.1.1", "fe80::1"]}]
    head = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\n"
    assert s.parse_route(head + "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\n"
                                "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\n") == ("eth0", "192.168.1.1")
    assert s.parse_nmcli("My\\: net:802-11-wireless:wlan0\nlo:loopback:\n") == [
        {"name": "My: net", "type": "802-11-wireless", "iface": "wlan0"}]


@unix_only
def test_a_changed_setting_is_noticed(tw, monkeypatch, tmp_path):
    import config_drift
    import unix_settings

    before = {"dns": [{"alias": "default", "servers": ["9.9.9.9"]}], "ok": True, "wininet_proxy": "none",
              "fw_profiles": [{"name": "firewall", "enabled": True}], "adapters": []}
    monkeypatch.setattr(config_drift, "STATE_PATH", str(tmp_path / "state.json"))
    monkeypatch.setattr(config_drift, "_prev", None)
    monkeypatch.setattr(unix_settings, "snapshot", lambda: before)
    config_drift.poll(force=True)
    after = {**before, "wininet_proxy": "HTTP=evil:80", "fw_profiles": [{"name": "firewall", "enabled": False}]}
    monkeypatch.setattr(unix_settings, "snapshot", lambda: after)
    assert {c["field"] for c in config_drift.poll(force=True)} == {"wininet_proxy", "fw_profiles"}


@unix_only
def test_real_settings_and_network_can_be_read(tw):
    import unix_settings

    assert unix_settings.snapshot()["ok"]
    assert unix_settings.network()["ok"]


@unix_only
def test_who_made_the_programs_of_this_system(tw, tmp_path):
    import unix_sign

    assert unix_sign.check("/usr/bin/curl" if MAC else "/bin/bash", 20)["status"] == "Valid"
    copy = tmp_path / "copy"
    shutil.copy("/usr/bin/curl" if MAC else "/bin/bash", copy)
    if MAC:
        assert unix_sign.check(str(copy), 20)["status"] == "Valid"  # the signature moves along
        with open(copy, "r+b") as f:
            f.seek(70000)
            f.write(b"zz")
        assert unix_sign.check(str(copy), 20)["status"] == "HashMismatch"
    else:
        assert unix_sign.check(str(copy), 20)["status"] == "NotSigned"
    assert unix_sign.check(str(tmp_path / "gone"), 20)["status"] == "missing"


@pytest.mark.skipif(not LINUX, reason="Linux")
def test_program_whose_file_was_swapped_is_not_trusted(tw, tmp_path):
    import proc_table

    path = tmp_path / "sleeper"
    shutil.copy("/bin/sleep", path)
    child = subprocess.Popen([str(path), "60"])
    try:
        assert not proc_table.replaced(child.pid)
        path.unlink()
        shutil.copy("/bin/bash", path)
        assert proc_table.replaced(child.pid)
    finally:
        child.kill()
        child.wait()


@pytest.mark.parametrize("path, odd", [
    ("/tmp/updater", True), ("/private/tmp/x", True), ("/var/tmp/x", True), ("/dev/shm/x", True),
    ("/private/var/folders/ab/cd/T/x", True), ("/Users/a/Downloads/x", True), ("/home/a/Downloads/x", True),
    ("/tmp/.mount_CursorAb/cursor", True), ("/usr/bin/curl", False), ("/Applications/A.app/Contents/MacOS/A", False),
    ("/opt/homebrew/bin/x", False), ("/home/a/.local/bin/x", False),
])
def test_folders_that_anything_can_write_to(tw, path, odd):
    import signals

    assert signals._suspicious_path(path) is odd


def test_limits_are_told(tw):
    import limits

    said = limits.current()
    assert said["name"] == ("Windows" if WINDOWS else "macOS" if MAC else "Linux")
    assert bool(said["limits"]) is not WINDOWS
    assert all(text.endswith(".") for text in said["limits"])


# --- Blocking -------------------------------------------------------------

@pytest.mark.parametrize("bad", ["8.8.4.4'; calc", "8.8.4.4 }", "$(id)", "example.com", ""])
def test_only_an_address_reaches_the_administrator_command(tw, bad):
    import unix_firewall

    for script in (unix_firewall.nft_script, unix_firewall.mac_script):
        with pytest.raises(ValueError):
            script("apply", bad, 60)


def test_block_commands(tw):
    import unix_firewall as u

    nft = u.nft_script("apply", "8.8.4.4", 60)
    assert "add element inet trafficwatch out4 { 8.8.4.4 timeout 60m }" in nft and "flush ruleset" not in nft
    assert "timeout 60m" not in u.nft_script("clear", "8.8.4.4")
    assert "in6 { 2001:4860::1 }\nadd element" not in u.nft_script("apply", "2001:4860::1", outbound_only=True)
    pf = u.mac_script("apply", "2001:4860::1", 60)
    assert "com.apple/250.TrafficWatch.2001_4860__1" in pf and "block drop out quick from any to 2001:4860::1" in pf
    assert "+ 3600" in pf and "pfctl -d" not in pf


@unix_only
def test_saying_no_changes_nothing(tw, monkeypatch, tmp_path):
    import firewall
    import unix_firewall as u

    said_no = subprocess.CompletedProcess([], 126 if LINUX else 1, "", "execution error: User canceled. (-128)")
    monkeypatch.setattr(u, "PATH", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(u, "unavailable", lambda: "")
    monkeypatch.setattr(u, "_is_root", lambda: False)
    monkeypatch.setattr(u, "_find", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(u, "_run", lambda cmd, text="": said_no)
    done = firewall.block_ip("8.8.4.4", minutes=60)
    assert done["cancelled"] and not done["ok"] and u.blocks() == {}
    monkeypatch.setattr(u, "_run", lambda cmd, text="": subprocess.CompletedProcess([], 0, "", ""))
    assert firewall.block_ip("8.8.4.4", minutes=60)["ok"]
    assert "8.8.4.4" in u.blocks() and firewall.list_rules()["rules"]
    monkeypatch.setattr(u, "_boot", lambda: "after a restart")
    assert u.blocks() == {}  # both systems forget the rules then


_REAL = """
import socket, sys, time
sys.path.insert(0, sys.argv[1])
import unix_firewall as u
u.PATH = sys.argv[2]
def reach(ip):
    try:
        socket.create_connection((ip, 443), timeout=4).close()
        return True
    except OSError:
        return False
A, B = "1.1.1.1", "1.0.0.1"
assert reach(A) and reach(B), "this machine cannot reach the test addresses"
held = socket.create_connection((A, 443), timeout=4)
print(u.change("apply", A, 1), u.change("apply", B))
assert not reach(A) and not reach(B)
assert u.change("clear", B)["ok"] and reach(B)
assert not reach(A)
time.sleep(75)
assert reach(A), "the block did not end by itself"
print("REAL BLOCK OK")
"""


@runner_only
def test_real_block_stops_traffic_and_ends_by_itself(tw, tmp_path):
    from conftest import APP_DIR

    if LINUX and not shutil.which("nft", path="/usr/sbin:/usr/bin"):
        subprocess.run(["sudo", "apt-get", "install", "-yq", "nftables"], check=True)
    done = subprocess.run(
        ["sudo", "-n", sys.executable, "-c", _REAL, str(APP_DIR), str(tmp_path / "blocks.json")],
        capture_output=True, text=True, timeout=200,
    )
    print(done.stdout, done.stderr)
    assert "REAL BLOCK OK" in done.stdout
