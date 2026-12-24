"""The live DNS + TCP helper: what may start it, what it reports, what it costs."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
import subprocess
import sys
import time

import pytest

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows helper")
throwaway_windows = pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("GITHUB_ACTIONS"),
    reason="needs administrator rights, so only on a throwaway test machine",
)


@pytest.fixture()
def ipc(tw):
    import helper_ipc

    return helper_ipc


def test_the_app_starts_only_the_helper_it_was_made_with(ipc):
    with open(ipc.HELPER_SRC, encoding="ascii", newline="") as f:
        text = f.read().replace("\r", "")
    assert ipc.HELPER_SHA256 == hashlib.sha256(text.encode()).hexdigest().upper()


def test_launch_script_takes_no_outside_text(ipc):
    script = ipc._launch_script(1234, "S-1-5-21-1-2-3-1001", "TrafficWatch-helper-ab12")
    assert "$parent = 1234\n" in script and "$sid = 'S-1-5-21-1-2-3-1001'\n" in script
    assert script.index("exit 3") < script.index("Add-Type")  # checked before it is compiled
    for bad in ("S-1-5'; calc", "Everyone", "S-1-5-21\n"):
        with pytest.raises(ValueError):
            ipc._launch_script(1234, bad, "ok")
    with pytest.raises(ValueError):
        ipc._launch_script(1234, "", "x'; calc")


def test_a_quote_in_the_folder_name_stays_data(ipc, monkeypatch):
    # PowerShell also takes curly quotes as the end of quoted text.
    for quote in "'\u2018\u2019\u201a\u201b":
        monkeypatch.setattr(ipc, "HELPER_SRC", f"C:\\a{quote}; calc #\\tw_helper.cs")
        assert "calc" not in ipc._launch_script(1, "", "ok")


def test_nothing_runs_before_the_safe_module_path(tw):
    import elevate

    early = elevate.PREAMBLE.split("$env:PSModulePath")[0]
    assert not re.search(r"\b[A-Z][a-z]+-[A-Z]", early)


@windows_only
def test_a_pipe_from_an_ordinary_program_is_not_believed(ipc, monkeypatch):
    monkeypatch.setattr(ipc, "_made_by_administrator", lambda fd: False)
    monkeypatch.setattr(ipc, "_pipe_path", os.devnull)
    with pytest.raises(OSError):
        ipc._open_pipe()


@windows_only
def test_saying_no_to_windows_is_reported(ipc, monkeypatch):
    import elevate

    asked = []

    class Asking:
        def __init__(self, cmd, **kw):
            asked.append(cmd)

        def poll(self):
            return elevate.CANCELLED

    monkeypatch.setattr(ipc, "try_connect", lambda timeout=0: False)
    monkeypatch.setattr(ipc, "_message_box_yes_no", lambda *a: "yes")
    monkeypatch.setattr(ipc, "_current_user_sid", lambda: "S-1-5-21-1-2-3-1001")
    monkeypatch.setattr(ipc.subprocess, "Popen", Asking)
    done = ipc.start_with_consent()
    assert done["cancelled"] and not done["ok"]
    line = asked[0][-1]
    assert "RunAs" in line and len(line) < 30000
    encoded = re.search(r"'-EncodedCommand','([^']+)'", line).group(1)
    assert ipc.HELPER_SHA256 in base64.b64decode(encoded).decode("utf-16-le")


def _start(ipc):
    import elevate

    pipe = "TrafficWatch-helper-test" + str(os.getpid())
    ipc._pipe_path = "\\\\.\\pipe\\" + pipe
    encoded = elevate.encode(ipc._launch_script(os.getpid(), ipc._current_user_sid(), pipe))
    return subprocess.Popen(["powershell.exe", *elevate.arguments(encoded)], stdin=subprocess.DEVNULL)


def _until(check, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        found = check()
        if found:
            return found
        time.sleep(0.2)
    return check()


@throwaway_windows
def test_a_changed_helper_file_is_refused(ipc, tmp_path, monkeypatch):
    fake = tmp_path / "tw_helper.cs"
    with open(ipc.HELPER_SRC, encoding="ascii") as f:
        fake.write_text(f.read() + "// changed\n", encoding="ascii")
    monkeypatch.setattr(ipc, "HELPER_SRC", str(fake))
    assert _start(ipc).wait(60) == 3


@throwaway_windows
def test_helper_reports_names_directions_and_bytes(ipc):
    helper = _start(ipc)
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    seen_dns, seen_tcp = [], []
    try:
        assert _until(lambda: ipc.try_connect(timeout=0.5), 60), helper.poll()
        assert _until(lambda: ipc.status()["dns"] and ipc.status()["tcp"]), ipc.status()
        assert ipc.status()["tcp_error"] is None and ipc.status()["last_error"] is None

        # Sysmon is not on a fresh machine, and asking for it must not disturb the rest.
        ipc.send_op("sysmon_start")
        assert _until(lambda: ipc.status()["sysmon_error"]) == "Sysmon is not installed on this PC."
        assert ipc.status()["dns"] and ipc.status()["tcp"] and not ipc.status()["sysmon"]

        # Nobody else may listen in, even as the same user.
        other = subprocess.run(
            [sys.executable, "-c", f"open(r'{ipc._pipe_path}', 'r+b', buffering=0)"],
            capture_output=True, text=True, timeout=30,
        )
        assert other.returncode != 0

        with pytest.raises(OSError):
            socket.getaddrinfo("trafficwatch-test.invalid", 80)
        client = socket.create_connection(("127.0.0.1", port))
        inside, _ = server.accept()
        client.sendall(b"x" * 5000)
        got = 0
        while got < 5000:
            got += len(inside.recv(65536))
        inside.sendall(b"y" * 700)
        client.recv(65536)
        here = client.getsockname()[1]

        def flow(local, remote):
            seen_tcp.extend(ipc.drain_tcp_events())
            return next((e for e in reversed(seen_tcp)
                         if e["local_port"] == local and e["remote_port"] == remote and e["kind"] == "bytes"), None)

        out = _until(lambda: flow(here, port))
        into = _until(lambda: flow(port, here))
        mine = [e for e in seen_tcp if port in (e["local_port"], e["remote_port"])]
        assert out and into, mine
        assert (out["dir"], out["bytes_out"], out["bytes_in"]) == ("connect", 5000, 700), mine
        assert (into["dir"], into["bytes_out"], into["bytes_in"]) == ("accept", 700, 5000), mine
        assert out["pid"] == os.getpid() and out["proc"].lower() == "python"
        assert out["local_ip"] == out["remote_ip"] == "127.0.0.1"

        def looked_up():
            seen_dns.extend(ipc.drain_events())
            return [e for e in seen_dns if e["name"] == "trafficwatch-test.invalid"]

        names = _until(looked_up)
        assert names and {e["pid"] for e in names} == {os.getpid()}
        said = [(e["status"], e["nxdomain"], e["results"]) for e in names]
        assert any(e["nxdomain"] for e in names), f"lookup: {said}"

        client.close()
        inside.close()
        assert _until(lambda: [e for e in ipc.drain_tcp_events()
                               if e["kind"] == "close" and here in (e["local_port"], e["remote_port"])])

        # A busy link: the helper has to stay light.
        a = socket.create_connection(("127.0.0.1", port))
        b, _ = server.accept()
        ask = f"[Diagnostics.Process]::GetProcessById({helper.pid}).TotalProcessorTime.TotalSeconds"

        def used():
            done = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ask],
                                  capture_output=True, text=True, timeout=60)
            return float(done.stdout)

        before, start = used(), time.time()
        for _ in range(20000):
            a.sendall(b"z" * 100)
            b.recv(65536)
        time.sleep(4)  # Windows hands events over in batches; let the helper work through them
        cost = used() - before
        print(f"\nhelper: {cost:.2f}s of processor time for 20000 sends in {time.time() - start:.1f}s")
        assert cost < 5
        a.close()
        b.close()

        ipc.send_op("shutdown")
        assert helper.wait(30) == 0
        left = subprocess.run(["logman.exe", "query", "TrafficWatch-live", "-ets"], capture_output=True, timeout=30)
        assert left.returncode != 0  # its listening session is gone too
    finally:
        server.close()
        if helper.poll() is None:
            helper.kill()
        ipc._close_pipe()
        ipc._pipe_path = ""
