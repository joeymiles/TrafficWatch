"""Who made a program: Apple's code signing on macOS, the package manager on Linux.

Linux has no signatures inside programs. A file that belongs to an installed
package, and still has the content that package came with, is the closest thing.
Results have the same fields as the Windows check, plus "kind".
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import time
from typing import Any

import unix_sockets

# What Gatekeeper accepts: Apple itself, the App Store, and registered developers.
# A certificate that anyone can make for their own testing is not enough.
_KNOWN_MAKER = (
    "anchor apple or (anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists) or "
    "(anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
    "certificate leaf[field.1.2.840.113635.100.6.1.13] exists)"
)
_DPKG = "/var/lib/dpkg/info"
_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def _result(status: str, publisher: str | None = None, kind: str = "signature", error: str | None = None) -> dict[str, Any]:
    signed = {"Valid": True, "NotSigned": False, "HashMismatch": False, "NotTrusted": False}.get(status)
    return {
        "signed": signed, "status": status, "publisher": publisher, "issuer": None,
        "expired": None, "error": error, "kind": kind,
    }


def check(path: str, timeout: float) -> dict[str, Any]:
    if not os.path.isfile(path):
        return _result("missing")
    try:
        return _mac(path, timeout) if unix_sockets.MAC else _linux(path, timeout)
    except subprocess.TimeoutExpired:
        return _result("timeout", error="lookup timed out")
    except (OSError, ValueError) as exc:
        return _result("error", error=str(exc)[:200])


def _run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, env=_ENV,
        encoding="utf-8", errors="replace",
    )


# --- macOS ----------------------------------------------------------------

def _mac(path: str, timeout: float) -> dict[str, Any]:
    # Only the program file itself: reading every file of a large app takes long.
    done = _run(["/usr/bin/codesign", "--verify", "--ignore-resources", f"-R={_KNOWN_MAKER}", "--", path], timeout)
    return _mac_answer(done) or _result("Valid", _mac_maker(path, timeout))


def _mac_answer(done: subprocess.CompletedProcess) -> dict[str, Any] | None:
    """None: signed by a known maker."""
    if done.returncode == 0:
        return None
    if done.returncode == 3:
        return _result("NotTrusted", error="signed, but not by a maker that Apple knows")
    if "not signed at all" in done.stderr:
        return _result("NotSigned")
    if "invalid signature" in done.stderr or "modified" in done.stderr:
        return _result("HashMismatch", error="changed after it was signed")
    if done.returncode == 1 and not re.search(r"No such (file|process)|Permission denied|not permitted", done.stderr):
        return _result("NotTrusted", error="macOS does not accept its signature")  # taken back by Apple, for example
    return _result("error", error=done.stderr.strip()[-200:] or "codesign failed")


_running: dict[tuple, tuple[float, dict[str, Any] | None]] = {}


def mac_running(pid: int, path: str, on_disk: dict[str, Any]) -> dict[str, Any]:
    """The answer for the program itself. Its file may have been swapped for a genuine one."""
    try:
        st = os.stat(path)
        at = (pid, path, st.st_ino, st.st_ctime_ns)
    except OSError:
        at = (pid, path, 0, 0)
    now = time.monotonic()
    hit = _running.get(at)
    if hit is None or now - hit[0] > 60:
        try:
            done = _run(["/usr/bin/codesign", "--verify", "--ignore-resources", f"-R={_KNOWN_MAKER}", str(int(pid))], 5)
            answer = _mac_answer(done)
            if answer and answer["status"] == "error":
                answer = _result("unknown", error="macOS did not answer for the running program")
        except (OSError, subprocess.TimeoutExpired):
            answer = _result("unknown", error="macOS did not answer for the running program")
        if len(_running) > 2000:
            _running.clear()
        hit = _running[at] = (now, answer)
    return {**hit[1], "path": path} if hit[1] else on_disk


def _mac_maker(path: str, timeout: float) -> str | None:
    apple = _run(["/usr/bin/codesign", "--verify", "--ignore-resources", "-R=anchor apple", "--", path], timeout)
    if apple.returncode == 0:
        return "Apple"
    text = _run(["/usr/bin/codesign", "-d", "--verbose=2", "--", path], timeout).stderr
    # The path and the program's own name come first and can hold anything, so read the last group.
    groups = re.findall(r"(?:^Authority=.+\n)+", text, re.M)
    name = groups[-1].split("\n")[0].partition("=")[2].strip() if groups else ""
    m = re.match(r"Developer ID Application: (.+?)(?: \([A-Z0-9]{10}\))?$", name)
    if m:
        return m[1]
    if name == "Apple Mac OS Application Signing":
        return "a Mac App Store developer"
    return None


# --- Linux ----------------------------------------------------------------

def _linux(path: str, timeout: float) -> dict[str, Any]:
    real = os.path.realpath(path)
    snap = _snap(real)
    if snap:
        return snap
    if not os.path.isdir(_DPKG):
        return _result("unsupported", kind="package", error="this Linux system has no package list that can be read here")
    return _dpkg(real, timeout)


def _snap(real: str) -> dict[str, Any] | None:
    """Snap packages are read-only disks. One installed without the store has a revision like x1."""
    m = re.match(r"^/snap/([a-z0-9][a-z0-9_-]*)/(x?\d+)/", real)
    if not m:
        return None
    where = f"/snap/{m[1]}/{m[2]}"
    with open("/proc/self/mounts", encoding="utf-8") as f:
        mounted = any(p[1] == where and p[2] in ("squashfs", "fuse.squashfuse", "fuse.snapfuse")
                      for p in (line.split() for line in f) if len(p) > 2)
    if not mounted or m[2].startswith("x"):
        return _result("NotSigned", kind="package")
    return _result("Valid", f"{m[1]} snap", "package")


def _names(real: str) -> list[str]:
    """/bin and /lib now live under /usr, but some packages still list the old place."""
    out = [real]
    if real.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib")):
        out.append(real[4:])
    return out


def _dpkg(real: str, timeout: float) -> dict[str, Any]:
    if re.search(r"[*?\[\]\\\n]", real):
        return _result("NotSigned", kind="package")  # dpkg would read these as a pattern
    for name in _names(real):
        done = _run(["/usr/bin/dpkg-query", "-S", "--", name], timeout)
        for line in done.stdout.splitlines() if done.returncode == 0 else ():
            owners, _, listed = line.rpartition(": ")
            if listed == name and not owners.startswith("diversion "):
                return _unchanged(real, name, owners.split(", ")[0])
    return _result("NotSigned", kind="package")


def _unchanged(real: str, name: str, package: str) -> dict[str, Any]:
    short = package.split(":")[0]
    want = None
    for listing in (f"{_DPKG}/{package}.md5sums", f"{_DPKG}/{short}.md5sums"):
        try:
            with open(listing, encoding="utf-8", errors="replace") as f:
                want = next((line[:32] for line in f if line[34:].rstrip("\n") == name[1:]), None)
            break
        except OSError:
            continue
    if want is None:
        # The package names this file but not its content, as for one that it makes while installing.
        return _result("unknown", f"{short} package", "package", "the package does not say what this file should contain")
    digest = hashlib.md5(usedforsecurity=False)  # the only sum that packages list
    with open(real, "rb") as f:
        while block := f.read(1 << 20):
            digest.update(block)
    if digest.hexdigest() != want:
        return _result("HashMismatch", f"{short} package", "package", "changed after its package was installed")
    return _result("Valid", f"{short} package", "package")
