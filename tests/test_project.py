"""Earlier regression scripts, package floors, and release notes."""
from __future__ import annotations

import importlib.metadata
import importlib.util
import re
import subprocess
import sys

import pytest

from conftest import APP_DIR, REPO

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="uses Windows tools")


@pytest.mark.parametrize(
    "name",
    [
        "test_localhost_auth",
        "test_false_positives",
        "test_cmdline_redact",
        "test_helper_dns",
        pytest.param("test_authenticode_literal", marks=windows_only),
    ],
)
def test_earlier_regression_script(tw, name):
    spec = importlib.util.spec_from_file_location(name, APP_DIR / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert not module.main()


@windows_only
def test_port_gate_selftest():
    done = subprocess.run(
        [sys.executable, str(APP_DIR / "tools" / "test_gate.py"), "selftest"],
        capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 0, done.stdout + done.stderr


def _outdated(tmp_path, text):
    import preflight

    path = tmp_path / "requirements.txt"
    path.write_text(text, encoding="utf-8")
    return preflight.outdated_requirements(path)


def test_installed_packages_meet_requirements(tw):
    import preflight

    assert preflight.outdated_requirements() == []


def test_old_and_missing_packages_are_noticed(tw, tmp_path):
    have = importlib.metadata.version("flask")
    assert _outdated(tmp_path, f"# note\n\nFlask=={have}\n") == []
    assert _outdated(tmp_path, "Flask>=999.0\n") == ["Flask"]
    assert _outdated(tmp_path, "no-such-package-tw>=1.0\n") == ["no-such-package-tw"]


def test_windows_only_packages_are_skipped_elsewhere(tw, tmp_path, monkeypatch):
    line = 'no-such-package-tw>=1.0; sys_platform == "win32"\n'
    monkeypatch.setattr(sys, "platform", "linux")
    assert _outdated(tmp_path, line) == []
    monkeypatch.setattr(sys, "platform", "win32")
    assert _outdated(tmp_path, line) == ["no-such-package-tw"]


def test_changelog_covers_this_version(tw):
    from version import __version__

    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)
    assert f"## {__version__}" in (REPO / "CHANGELOG.md").read_text(encoding="utf-8")


@windows_only
@pytest.mark.parametrize("script", ["start.ps1", "app/uninstall.ps1"])
def test_windows_scripts_parse(script):
    path = REPO / script
    assert path.read_bytes().isascii()
    check = (
        "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
        f"'{path}',[ref]$null,[ref]$e); exit $e.Count"
    )
    assert subprocess.run(["powershell", "-NoProfile", "-Command", check], timeout=60).returncode == 0


@pytest.mark.skipif(sys.platform == "win32", reason="needs sh")
def test_shell_launcher_parses():
    assert subprocess.run(["sh", "-n", str(REPO / "start.sh")], timeout=30).returncode == 0


def test_what_a_script_hides_is_hidden():
    """The class only works for every element with a rule of its own that no other rule beats."""
    css = (REPO / "app/static/css/style.css").read_text(encoding="utf-8")
    assert re.search(r"^\.hidden \{ display: none !important; \}", css, re.M)
