"""Build the Windows installer: TrafficWatch-<version>-setup.exe.

    python packaging/build_windows.py

Puts together the official Python for Windows, the packages the app needs, and
the app, then runs Inno Setup. Every download is checked before it is used:
Python and the packages against the checksums in this folder, and Microsoft's
WebView2 setup against its signature. Run it with the same Python version as
PYTHON, because pip picks the packages for the Python that runs it.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
WORK = REPO / "build" / "windows"
STAGE = WORK / "stage"

PYTHON = "3.14.11"
PYTHON_SHA256 = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
PYTHON_URL = f"https://www.python.org/ftp/python/{PYTHON}/python-{PYTHON}-embed-amd64.zip"
WEBVIEW2_URL = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"

# Repository files that go into the installer. Nothing else does.
SHIPPED = ("app", "plugin", ".claude-plugin", "LICENSE")
LEFT_OUT = ("app/tools/", "app/requirements.txt")


def fetch(url: str, target: Path) -> Path:
    with urllib.request.urlopen(url, timeout=60) as r, open(target, "wb") as f:
        shutil.copyfileobj(r, f)
    return target


def add_python() -> None:
    package = fetch(PYTHON_URL, WORK / "python.zip")
    if hashlib.sha256(package.read_bytes()).hexdigest() != PYTHON_SHA256:
        raise SystemExit("The Python download does not match its checksum.")
    folder = STAGE / "python"
    with zipfile.ZipFile(package) as z:
        z.extractall(folder)
    # This file is the whole search path: no other Python on the computer, and
    # no environment variable, can add code to Traffic Watch.
    short = "".join(PYTHON.split(".")[:2])
    (folder / f"python{short}._pth").write_text(f"python{short}.zip\n.\nLib\\site-packages\n..\\app\n", encoding="ascii")
    # proxy-tools only exists as source. Build it with a checked setuptools, in an environment of its own.
    subprocess.run([sys.executable, "-m", "venv", str(WORK / "venv")], check=True)
    pip = [str(WORK / "venv" / "Scripts" / "python.exe"), "-m", "pip", "install", "--quiet",
           "--disable-pip-version-check", "--require-hashes", "--no-deps", "--only-binary", ":all:"]
    subprocess.run([*pip, "-r", str(HERE / "requirements-build.txt")], check=True)
    subprocess.run([*pip, "--no-binary", "proxy-tools", "--no-build-isolation", "--no-compile",
                    "--target", str(folder / "Lib" / "site-packages"),
                    "-r", str(HERE / "requirements-windows.txt")], check=True)
    shutil.rmtree(folder / "Lib" / "site-packages" / "bin", ignore_errors=True)


def add_app() -> None:
    names = subprocess.run(["git", "ls-files", "-z", *SHIPPED], cwd=REPO, check=True, capture_output=True, text=True)
    for name in filter(None, names.stdout.split("\0")):
        if name.startswith(LEFT_OUT):
            continue
        target = STAGE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / name, target)
    (STAGE / "app" / "installed").write_text("Made by the Windows installer. See paths.py.\n", encoding="ascii")


def add_webview2_setup() -> None:
    """Windows 11 has WebView2. Some Windows 10 computers do not, and the window needs it."""
    path = fetch(WEBVIEW2_URL, WORK / "MicrosoftEdgeWebview2Setup.exe")
    check = (
        "$s = Get-AuthenticodeSignature -LiteralPath $env:TW_FILE; "
        "if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation,') { exit 1 }"
    )
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"TW_FILE": str(path)}
    if subprocess.run(["powershell", "-NoProfile", "-Command", check], env=env).returncode:
        raise SystemExit("The WebView2 setup is not signed by Microsoft.")


def compiler() -> str:
    found = shutil.which("ISCC")
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        path = Path(base or "") / "Inno Setup 6" / "ISCC.exe"
        if not found and path.is_file():
            found = str(path)
    if not found:
        raise SystemExit("Inno Setup 6 is needed: https://jrsoftware.org/isinfo.php")
    return found


def main() -> None:
    if sys.platform != "win32" or sys.version_info[:2] != tuple(int(n) for n in PYTHON.split(".")[:2]):
        raise SystemExit(f"Run this on Windows with Python {PYTHON.rsplit('.', 1)[0]}.")
    version = re.search(r'__version__ = "([\d.]+)"', (REPO / "app" / "version.py").read_text(encoding="utf-8"))[1]
    shutil.rmtree(WORK, ignore_errors=True)
    STAGE.mkdir(parents=True)
    add_python()
    add_app()
    add_webview2_setup()
    subprocess.run([compiler(), "/Qp", f"/DVersion={version}", str(HERE / "windows.iss")], check=True)
    print(WORK / f"TrafficWatch-{version}-setup.exe")


if __name__ == "__main__":
    main()
