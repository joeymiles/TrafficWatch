"""Build the package for Ubuntu and Debian: traffic-watch_<version>_amd64.deb.

    python3 packaging/build_linux.py

Needs dpkg-deb. The package uses the system's own Python and WebKit, which it
asks for as dependencies, so they get the system's security updates. It brings
the other packages, with a build for each Python version in PYTHONS side by
side. A newer Python still works, with the slower parts of the same packages.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import common

WORK = common.REPO / "build" / "linux"
TREE = WORK / "tree"
HOME = TREE / "usr" / "lib" / "traffic-watch"
PYTHONS = ("3.11", "3.12", "3.13", "3.14")
SOURCE_ONLY = "proxy-tools"

CONTROL = """\
Package: traffic-watch
Version: {version}
Architecture: amd64
Maintainer: Joey Miles <198478472+joeymiles@users.noreply.github.com>
Installed-Size: {size}
Depends: python3 (>= 3.11), python3-gi, python3-gi-cairo, gir1.2-gtk-3.0, gir1.2-webkit2-4.1, ca-certificates, procps
Recommends: nftables, pkexec, libnotify-bin
Section: net
Priority: optional
Homepage: https://github.com/joeymiles/TrafficWatch
Description: Shows which programs talk to which addresses
 Traffic Watch shows the connections of this computer on a globe and in a
 list, and says when something needs a look. Everything stays on this
 computer.
"""


def add_packages() -> None:
    """Like common.add_packages, but for several Python versions."""
    venv = WORK / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    pip = [str(venv / "bin" / "python"), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
           "--require-hashes", "--no-deps", "--no-compile"]
    subprocess.run([*pip, "--only-binary", ":all:", "-r", str(common.HERE / "requirements-build.txt")], check=True)
    blocks = (common.HERE / "requirements-linux.txt").read_text(encoding="utf-8").replace("\\\n", "").splitlines()
    for name, lines in {"source": [b for b in blocks if b.startswith(SOURCE_ONLY + "==")],
                        "wheels": [b for b in blocks if not b.startswith(SOURCE_ONLY + "==")]}.items():
        (WORK / f"{name}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    target = HOME / "packages"
    subprocess.run([*pip, "--no-build-isolation", "--target", str(target), "-r", str(WORK / "source.txt")], check=True)
    for python in PYTHONS:
        part = WORK / f"packages-{python}"
        subprocess.run([*pip, "--only-binary", ":all:", "--python-version", python, "--implementation", "cp",
                        "--abi", "cp" + python.replace(".", ""), "--abi", "abi3", "--abi", "none",
                        "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux2014_x86_64",
                        "--target", str(part), "-r", str(WORK / "wheels.txt")], check=True)
        shutil.copytree(part, target, dirs_exist_ok=True)
    shutil.rmtree(target / "bin", ignore_errors=True)


def put(source: Path, target: str, mode: int = 0o644) -> None:
    path = TREE / target
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, path)
    path.chmod(mode)


def main() -> None:
    if not sys.platform.startswith("linux"):
        raise SystemExit("Run this on Linux.")
    shutil.rmtree(WORK, ignore_errors=True)
    HOME.mkdir(parents=True)
    add_packages()
    common.add_app(HOME, "Linux package")
    ours = common.HERE / "linux"
    put(ours / "traffic-watch", "usr/bin/traffic-watch", 0o755)
    put(ours / "traffic-watch.desktop", "usr/share/applications/traffic-watch.desktop")
    put(common.REPO / "app/static/trafficwatch-icon.png", "usr/share/icons/hicolor/256x256/apps/traffic-watch.png")
    put(common.REPO / "LICENSE", "usr/share/doc/traffic-watch/copyright")
    size = sum(p.stat().st_size for p in TREE.rglob("*") if p.is_file()) // 1024
    (TREE / "DEBIAN").mkdir()
    (TREE / "DEBIAN" / "control").write_text(CONTROL.format(version=common.version(), size=size), encoding="utf-8")
    for script in ("postinst", "prerm"):
        put(ours / script, f"DEBIAN/{script}", 0o755)
    for path in [TREE, *TREE.rglob("*")]:
        if path.is_dir():
            path.chmod(0o755)
    package = WORK / f"traffic-watch_{common.version()}_amd64.deb"
    subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(TREE), str(package)], check=True)
    print(package)


if __name__ == "__main__":
    main()
