"""What every installer build needs: checked downloads, the packages, and the app's files."""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

# Repository files that go into an installer. Nothing else does.
SHIPPED = ("app", "plugin", ".claude-plugin", "LICENSE")
LEFT_OUT = ("app/tools/", "app/requirements.txt")
WINDOWS_ONLY = ("app/uninstall.ps1", "app/firewall_rule.ps1", "app/authenticode.ps1", "app/helper/")
UNIX_ONLY = ("app/uninstall_unix.py",)


def version() -> str:
    return re.search(r'__version__ = "([\d.]+)"', (REPO / "app" / "version.py").read_text(encoding="utf-8"))[1]


def fetch(url: str, target: Path, sha256: str | None = None) -> Path:
    with urllib.request.urlopen(url, timeout=60) as r, open(target, "wb") as f:
        shutil.copyfileobj(r, f)
    if sha256 and hashlib.sha256(target.read_bytes()).hexdigest() != sha256:
        raise SystemExit(f"The download does not match its checksum: {url}")
    return target


def add_packages(python: str | Path, work: Path, target: Path, system: str, *more: str) -> None:
    """Install requirements-<system>.txt into target, for the Python that is given."""
    venv = work / "venv"
    subprocess.run([str(python), "-m", "venv", str(venv)], check=True)
    inside = venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    pip = [str(inside), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
           "--require-hashes", "--no-deps", "--only-binary", ":all:"]
    # proxy-tools only exists as source. Build it with a checked setuptools, in an environment of its own.
    subprocess.run([*pip, "-r", str(HERE / "requirements-build.txt")], check=True)
    subprocess.run([*pip, "--no-binary", "proxy-tools", "--no-build-isolation", "--no-compile", *more,
                    "--target", str(target), "-r", str(HERE / f"requirements-{system}.txt")], check=True)
    shutil.rmtree(target / "bin", ignore_errors=True)


def add_app(target: Path, made_by: str) -> None:
    left_out = LEFT_OUT + (UNIX_ONLY if sys.platform == "win32" else WINDOWS_ONLY)
    names = subprocess.run(["git", "ls-files", "-z", *SHIPPED], cwd=REPO, check=True, capture_output=True, text=True)
    for name in filter(None, names.stdout.split("\0")):
        if name.startswith(left_out):
            continue
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / name, path)
        if name.startswith("plugin/bin/"):
            path.chmod(0o755)
    (target / "app" / "installed").write_text(f"Made by the {made_by}. See paths.py.\n", encoding="ascii")
