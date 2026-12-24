"""Build the Mac app and its disk image: TrafficWatch-<version>-mac.dmg.

    python3 packaging/build_mac.py [--identity NAME --notary-profile NAME]

Needs a Mac with Apple silicon and Xcode's command line tools. Without an
identity the app is only signed for the Mac that built it. The identity and
the notary profile are names in that Mac's keychain; no key is read here.
"""
from __future__ import annotations

import argparse
import plistlib
import platform
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import common

WORK = common.REPO / "build" / "mac"
APP = WORK / "disk" / "Traffic Watch.app"
CONTENTS = APP / "Contents"
RESOURCES = CONTENTS / "Resources"
BUNDLE_ID = "io.github.joeymiles.trafficwatch"
OLDEST_MACOS = "13.0"

PYTHON = "3.14"
PYTHON_SHA256 = "31560ea435133f1f81691492e56a84471e618ce242a835eb87e24c79c57c993c"
PYTHON_URL = ("https://github.com/astral-sh/python-build-standalone/releases/download/20261215/"
              "cpython-3.14.11%2B20261215-aarch64-apple-darwin-install_only_stripped.tar.gz")
# Parts of Python that the app does not use.
UNUSED = ("idlelib", "tkinter", "turtledemo", "ensurepip", "test", "pydoc_data", "site-packages/pip")


def run(*cmd: str | Path) -> None:
    subprocess.run([str(c) for c in cmd], check=True)


def add_python() -> None:
    package = common.fetch(PYTHON_URL, WORK / "python.tar.gz", PYTHON_SHA256)
    with tarfile.open(package) as t:
        t.extractall(WORK, filter="data") if sys.version_info >= (3, 12) else t.extractall(WORK)
    fresh, home = WORK / "python", RESOURCES / "python"
    library = Path("lib") / f"python{PYTHON}"
    shutil.copytree(fresh, home, symlinks=True)
    common.add_packages(fresh / "bin" / "python3", WORK, home / library / "site-packages", "mac")
    for name in UNUSED:
        shutil.rmtree(home / library / name, ignore_errors=True)
    for path in [*(home / library / "site-packages").glob("pip-*"), *(home / library).glob("config-*"),
                 *(home / "bin").iterdir(), *(home / "lib").glob("*tcl*"), *(home / "lib").glob("*tk*"),
                 home / "include", home / "share"]:
        if path.name in ("python3", f"python{PYTHON}"):
            continue
        shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink(missing_ok=True)
    for path in (home / library / "lib-dynload").glob("_tkinter*"):
        path.unlink()
    (home / library / "site-packages" / "trafficwatch.pth").write_text("../../../../app\n", encoding="ascii")


def add_launcher() -> None:
    fresh = WORK / "python"
    library = f"libpython{PYTHON}.dylib"
    (CONTENTS / "MacOS").mkdir(parents=True)
    program = CONTENTS / "MacOS" / "TrafficWatch"
    run("clang", "-O2", "-Wall", "-arch", "arm64", f"-mmacosx-version-min={OLDEST_MACOS}",
        f"-I{fresh}/include/python{PYTHON}", common.HERE / "mac" / "launcher.c", fresh / "lib" / library,
        "-Wl,-rpath,@executable_path/../Resources/python/lib", "-o", program)
    named = subprocess.run(["otool", "-D", str(fresh / "lib" / library)], check=True, capture_output=True, text=True)
    run("install_name_tool", "-change", named.stdout.split()[-1], f"@rpath/{library}", program)


def add_icon() -> None:
    icons = WORK / "TrafficWatch.iconset"
    icons.mkdir()
    for size in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            name = f"icon_{size}x{size}{'@2x' if scale == 2 else ''}.png"
            run("sips", "-z", str(size * scale), str(size * scale), common.REPO / "app/static/trafficwatch-icon.png",
                "--out", icons / name)
    run("iconutil", "-c", "icns", icons, "-o", RESOURCES / "TrafficWatch.icns")


def add_info() -> None:
    info = {
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleName": "Traffic Watch",
        "CFBundleDisplayName": "Traffic Watch",
        "CFBundleExecutable": "TrafficWatch",
        "CFBundleIconFile": "TrafficWatch",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": common.version(),
        "CFBundleVersion": common.version(),
        "NSHumanReadableCopyright": "Copyright © 2026 Joey Miles",
        "LSMinimumSystemVersion": OLDEST_MACOS,
        "NSHighResolutionCapable": True,
        # The window shows a page that the app serves on this computer only.
        "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True},
    }
    with open(CONTENTS / "Info.plist", "wb") as f:
        plistlib.dump(info, f)


def compile_all() -> None:
    """Before signing, because a file that Python adds later breaks the signature."""
    run(RESOURCES / "python" / "bin" / "python3", "-m", "compileall", "-q", "-j", "0", "--invalidation-mode",
        "unchecked-hash", RESOURCES / "python" / "lib", RESOURCES / "app")


def is_program(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    with open(path, "rb") as f:
        return f.read(4) in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def sign(identity: str) -> None:
    how = ["codesign", "--force", "--sign", identity]
    if identity != "-":
        how += ["--options", "runtime", "--timestamp"]
    inner = [p for p in RESOURCES.rglob("*") if is_program(p)]
    for start in range(0, len(inner), 50):
        run(*how, *inner[start:start + 50])
    run(*how, APP)
    run("codesign", "--verify", "--deep", "--strict", APP)


def main() -> None:
    ap = argparse.ArgumentParser(description="Build the Mac app and its disk image.")
    ap.add_argument("--identity", default="-", help="a signing identity in this Mac's keychain")
    ap.add_argument("--notary-profile", help="a notarytool profile in this Mac's keychain")
    args = ap.parse_args()
    if sys.platform != "darwin" or platform.machine() != "arm64":
        raise SystemExit("Run this on a Mac with Apple silicon.")
    shutil.rmtree(WORK, ignore_errors=True)
    RESOURCES.mkdir(parents=True)
    add_python()
    common.add_app(RESOURCES, "Mac build")
    add_launcher()
    add_icon()
    add_info()
    compile_all()
    sign(args.identity)
    (WORK / "disk" / "Applications").symlink_to("/Applications")
    image = WORK / f"TrafficWatch-{common.version()}-mac.dmg"
    run("hdiutil", "create", "-quiet", "-volname", "Traffic Watch", "-srcfolder", WORK / "disk", "-format", "ULFO", image)
    if args.identity != "-":
        run("codesign", "--sign", args.identity, "--timestamp", image)
    if args.notary_profile:
        run("xcrun", "notarytool", "submit", image, "--keychain-profile", args.notary_profile, "--wait")
        run("xcrun", "stapler", "staple", image)
    print(image)


if __name__ == "__main__":
    main()
