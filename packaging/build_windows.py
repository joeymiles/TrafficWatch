"""Build the Windows installer: TrafficWatch-<version>-setup.exe.

    python packaging/build_windows.py

Puts together the official Python for Windows, the packages the app needs, and
the app, then runs Inno Setup. Every download is checked before it is used:
Python and the packages against the checksums in this folder, and Microsoft's
WebView2 setup against its signature. Run it with the same Python version as
PYTHON, because pip picks the packages for the Python that runs it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import common

WORK = common.REPO / "build" / "windows"
STAGE = WORK / "stage"

PYTHON = "3.14.11"
PYTHON_SHA256 = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
PYTHON_URL = f"https://www.python.org/ftp/python/{PYTHON}/python-{PYTHON}-embed-amd64.zip"
WEBVIEW2_URL = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"


def add_python() -> None:
    folder = STAGE / "python"
    with zipfile.ZipFile(common.fetch(PYTHON_URL, WORK / "python.zip", PYTHON_SHA256)) as z:
        z.extractall(folder)
    # This file is the whole search path: no other Python on the computer, and
    # no environment variable, can add code to Traffic Watch.
    short = "".join(PYTHON.split(".")[:2])
    (folder / f"python{short}._pth").write_text(f"python{short}.zip\n.\nLib\\site-packages\n..\\app\n", encoding="ascii")
    common.add_packages(sys.executable, WORK, folder / "Lib" / "site-packages", "windows")


def add_webview2_setup() -> None:
    """Windows 11 has WebView2. Some Windows 10 computers do not, and the window needs it."""
    path = common.fetch(WEBVIEW2_URL, WORK / "MicrosoftEdgeWebview2Setup.exe")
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
    shutil.rmtree(WORK, ignore_errors=True)
    STAGE.mkdir(parents=True)
    add_python()
    common.add_app(STAGE, "Windows installer")
    add_webview2_setup()
    subprocess.run([compiler(), "/Qp", f"/DVersion={common.version()}", str(common.HERE / "windows.iss")], check=True)
    print(WORK / f"TrafficWatch-{common.version()}-setup.exe")


if __name__ == "__main__":
    main()
