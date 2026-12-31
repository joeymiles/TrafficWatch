"""Start the real app in its own process: browser mode, desktop mode, and a taken port."""
from __future__ import annotations

import http.server
import json
import os
import re
import socket
import subprocess
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from conftest import APP_DIR

# desktop.py with the native window swapped for a stand-in that visits the page.
FAKE_WINDOW = textwrap.dedent(
    """
    import http.cookiejar, sys, types, urllib.request

    class Hook(list):
        def __iadd__(self, fn):
            self.append(fn)
            return self

    def create_window(title, url, **kw):
        jar = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        page = urllib.request.build_opener(jar).open(url, timeout=20)
        print("WINDOW", page.status, "TrafficWatch" in page.read().decode(), flush=True)
        names = ("closing", "minimized", "maximized", "restored")
        window.events = types.SimpleNamespace(**{n: Hook() for n in names})
        return window

    window = types.SimpleNamespace(
        hide=lambda: print("HIDDEN", flush=True), run_js=lambda js: print("TOLD", js, flush=True),
        show=lambda: print("SHOWN", flush=True), restore=lambda: print("RESTORED", flush=True),
        maximize=lambda: print("MAXIMIZED", flush=True), destroy=lambda: None,
    )

    def start(**kw):
        import desktop, time
        print("ICON", kw["icon"], flush=True)
        close = window.events.closing[0]
        print("CLOSE WITHOUT TRAY", close(), flush=True)
        desktop._runtime["tray"] = True
        print("CLOSE WITH TRAY", close(), flush=True)
        time.sleep(0.5)
        desktop.prefs.save(close_to_tray=False)
        print("CLOSE TURNED OFF", close(), flush=True)
        desktop.prefs.save(close_to_tray=True)
        desktop._quitting = True
        print("CLOSE ON QUIT", close(), flush=True)
        desktop._runtime["tray"] = False
        window.events.minimized[0]()
        print("SECOND START", desktop._show_main_window(), flush=True)

    fake = types.ModuleType("webview")
    fake.create_window, fake.start, fake.windows = create_window, start, []
    sys.modules["webview"] = fake
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW = lambda *a: print("DIALOG", a[1], flush=True)
    sys.argv = ["desktop.py", "--no-geo-download", "--no-tray"]
    import desktop
    sys.modules["desktop"] = desktop
    desktop.main()
    desktop.hard_exit(0)
    """
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _env(port: int) -> dict[str, str]:
    dead_proxy = "http://127.0.0.1:9"  # nothing leaves this computer
    return {
        **os.environ,
        "TRAFFICWATCH_PORT": str(port),
        "PYTHONUTF8": "1",
        "HTTP_PROXY": dead_proxy,
        "HTTPS_PROXY": dead_proxy,
        "NO_PROXY": "127.0.0.1,localhost",
    }


def _get(port: int, path: str):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
            return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


def test_browser_mode_starts_and_stays_locked(tmp_path):
    port = _free_port()
    log = tmp_path / "out.txt"
    with log.open("w") as out:
        proc = subprocess.Popen(
            [sys.executable, "app.py", "--no-geo-download"],
            cwd=APP_DIR, env=_env(port), stdout=out, stderr=subprocess.STDOUT,
        )
    try:
        deadline = time.time() + 60
        while True:
            try:
                status, body, headers = _get(port, "/api/boot-ping")
                break
            except OSError:
                assert proc.poll() is None and time.time() < deadline, log.read_text()
                time.sleep(0.3)
        assert status == 200
        assert json.loads(body)["pid"] == proc.pid or sys.platform == "win32"
        assert f"ws://127.0.0.1:{port}" in headers["Content-Security-Policy"]
        assert _get(port, "/")[0] == 401
        assert _get(port, "/api/boot-ready.js")[0] == 404
        code = re.search(r"/pair\?code=(\S+)", log.read_text())
        assert code, log.read_text()
    finally:
        proc.terminate()
        proc.wait(timeout=15)


def _run_desktop(port: int) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", FAKE_WINDOW],
        cwd=APP_DIR, env=_env(port), capture_output=True, text=True, timeout=90,
    )


def test_desktop_window_logs_in_by_itself():
    done = _run_desktop(_free_port())
    assert "WINDOW 200 True" in done.stdout, done.stdout + done.stderr
    assert done.returncode == 0
    icon = Path(re.search(r"^ICON (.+)$", done.stdout, re.M)[1])
    # A Linux window with an icon that gdk-pixbuf cannot read does not open.
    start = b"\x89PNG" if sys.platform.startswith("linux") else b"\0\0\1\0"
    assert icon.read_bytes()[:4] == start, icon
    # Closing keeps watching only when there is a tray icon to come back from.
    assert "CLOSE WITHOUT TRAY True" in done.stdout
    assert "CLOSE WITH TRAY False" in done.stdout and "HIDDEN" in done.stdout
    assert "CLOSE TURNED OFF True" in done.stdout
    assert "CLOSE ON QUIT True" in done.stdout
    # Opening it again brings a minimized window back, and the page hears about both.
    back = done.stdout.split("CLOSE ON QUIT True")[1]
    assert "SECOND START True" in back
    assert ("RESTORED" if sys.platform.startswith("linux") else "MAXIMIZED") in back
    assert "twWindowVisible(false)" in back and "twWindowVisible(true)" in back


def test_desktop_says_when_another_program_has_the_port():
    class Other(http.server.BaseHTTPRequestHandler):
        paths: list[str] = []
        tokens: list[str] = []

        def _answer(self):
            Other.paths.append(self.path)
            Other.tokens.append(self.headers.get("X-TW-Token") or "")
            self.send_error(404)

        do_GET = do_POST = _answer

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Other)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        done = _run_desktop(server.server_address[1])
    finally:
        server.shutdown()
    said = done.stdout + done.stderr
    assert "another program is using port" in said
    assert "WINDOW" not in said
    assert done.returncode == 3
    assert Other.paths
    assert not any(Other.tokens), "the show token went to a program that is not TrafficWatch"


@pytest.mark.parametrize(
    ("value", "want"),
    [("9100", 9100), ("", 8767), ("80", 8767), ("70000", 8767), ("abc", 8767), ("-1", 8767)],
)
def test_port_setting(tw, monkeypatch, value, want):
    monkeypatch.setenv("TRAFFICWATCH_PORT", value)
    assert tw._port_from_env() == want
