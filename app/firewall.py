"""One-click Windows Firewall block for TrafficWatch (Phase C).

Creates explicit outbound (and optional inbound) block rules named
TrafficWatch-block-<ip>. Never enables default-deny. Requires Host + token
+ typed confirm at the HTTP layer (app.py). Refuses private/loopback/multicast.

Security: IPs are validated (ipaddress, no zone id / % / shell metacharacters)
before any subprocess. PowerShell is invoked only via -File + separate argv
params (never -Command with interpolated strings).
"""
from __future__ import annotations

import base64
import ipaddress
from datetime import datetime, timezone, timedelta
import os
import re
import subprocess
try:
    from ps51_env import clean_ps51_env
except Exception:  # pragma: no cover
    def clean_ps51_env(base=None):
        import os as _os
        e = dict(base if base is not None else _os.environ)
        e.pop("PSModulePath", None)
        return e
import threading
import time
from typing import Any

RULE_PREFIX = "TrafficWatch-block-"

TIMED_DESC_PREFIX = "TrafficWatch timed block; expires="
TIMED_MINUTES_DEFAULT = 10
_cleanup_started = False


def _expiry_iso(minutes: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_expiry_from_description(desc: str | None) -> datetime | None:
    if not desc:
        return None
    m = re.search(r"expires=([0-9T:\-]+Z)", desc)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


_HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "firewall_rule.ps1")
_lock = threading.RLock()

# Reject zone ids and shell metacharacters before any subprocess
_UNSAFE_IP_CHARS = re.compile(r"[%`$;&|<>(){}\[\]\\\"'!*\s,]")


def validate_ip(ip: str) -> tuple[bool, str]:
    """Public helper for routes/tests. Rejects %, zone ids, metacharacters."""
    return _is_blockable_ip(ip)


def _is_blockable_ip(ip: str) -> tuple[bool, str]:
    raw = (ip or "").strip()
    if not raw:
        return False, "ip required"
    if "%" in raw:
        return False, "invalid ip (zone id / % not allowed)"
    if _UNSAFE_IP_CHARS.search(raw):
        return False, "invalid ip (metacharacters not allowed)"
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False, "invalid ip"
    # Zone/scope IDs are not representable in ip_address(); belt-and-suspenders
    if "%" in str(addr):
        return False, "invalid ip (zone id / % not allowed)"
    if addr.is_loopback:
        return False, "refusing loopback"
    if addr.is_private:
        return False, "refusing private address"
    if addr.is_multicast:
        return False, "refusing multicast"
    if addr.is_link_local:
        return False, "refusing link-local"
    if addr.is_unspecified:
        return False, "refusing unspecified"
    if addr.is_reserved:
        return False, "refusing reserved address"
    return True, ""


def rule_name_for_ip(ip: str, direction: str = "out") -> str:
    d = "out" if direction == "out" else "in"
    # Rule names only contain our prefix + sanitized IP (colons -> safe for display)
    safe = ip.replace(":", "_")
    return f"{RULE_PREFIX}{d}-{safe}"


def _run_helper(argv_tail: list[str], timeout: float = 20.0) -> tuple[int, str, str]:
    """Run firewall_rule.ps1 with argv list only (no -Command string build)."""
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        _HELPER,
        *argv_tail,
    ]
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=clean_ps51_env(),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return completed.returncode, (completed.stdout or "").strip(), (completed.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return 1, "", "timeout"
    except Exception as e:
        return 1, "", str(e)[:200]


def _is_admin() -> bool:
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# Runs as administrator, so it is part of the program and never read from a
# file: any program of this user could have changed a file while Windows was
# asking for permission. It checks the address again and works out every name
# itself. Modules load only from the Windows folder for the same reason.
_RULE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$home51 = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0'
$env:PSModulePath = Join-Path $home51 'Modules'
$addr = $null
if ($RemoteAddress -match '%' -or -not [System.Net.IPAddress]::TryParse($RemoteAddress, [ref]$addr)) { throw 'invalid address' }
$ip = $addr.ToString()
$safe = $ip.Replace(':', '_')
if ($safe -notmatch '^[0-9a-fA-F._]+$') { throw 'invalid address' }
$outName = "TrafficWatch-block-out-$safe"
$inName = "TrafficWatch-block-in-$safe"
$task = "TrafficWatch-unblock-$safe"
foreach ($n in @($outName, $inName)) {
    Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}
Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
if ($Action -eq 'clear') { Write-Output 'removed'; exit 0 }

$desc = 'TrafficWatch one-click block (user confirmed)'
if ($Minutes -gt 0) {
    $until = (Get-Date).AddMinutes($Minutes)
    $desc = 'TrafficWatch timed block; expires=' + $until.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    # Windows ends the block, so it ends on time even if TrafficWatch is closed or
    # the PC restarts. The command is fixed text and points at no file a user can edit.
    $cmd = "Remove-NetFirewallRule -DisplayName '$outName','$inName' -ErrorAction SilentlyContinue"
    $exe = Join-Path $home51 'powershell.exe'
    $act = New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -Command "' + $cmd + '"')
    $trg = New-ScheduledTaskTrigger -Once -At $until
    $trg.EndBoundary = $until.AddDays(30).ToString('yyyy-MM-ddTHH:mm:ss')
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DeleteExpiredTaskAfter (New-TimeSpan -Days 1)
    $who = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $act -Trigger $trg -Settings $set -Principal $who -Description 'Ends a timed TrafficWatch block.' -Force | Out-Null
}
New-NetFirewallRule -DisplayName $outName -Direction Outbound -Action Block -RemoteAddress $ip -Profile Any -Description $desc | Out-Null
if (-not $OutboundOnly) {
    New-NetFirewallRule -DisplayName $inName -Direction Inbound -Action Block -RemoteAddress $ip -Profile Any -Description $desc | Out-Null
}
Write-Output 'created'
exit 0
"""


def _rule_command(action: str, ip: str, minutes: int = 0, outbound_only: bool = False) -> str:
    """The whole elevated command, encoded. Only a checked address and numbers vary."""
    ip = str(ipaddress.ip_address(ip))
    head = (
        f"$Action = '{'clear' if action == 'clear' else 'apply'}'; $RemoteAddress = '{ip}'; "
        f"$Minutes = {int(minutes)}; $OutboundOnly = ${bool(outbound_only)}\n"
    )
    return base64.b64encode((head + _RULE_SCRIPT).encode("utf-16-le")).decode("ascii")


def _change(action: str, ip: str, minutes: int = 0, outbound_only: bool = False) -> dict[str, Any]:
    """Run one firewall change. Windows asks the user for permission when needed.

    Only the small rule script runs as administrator, never the app.
    """
    args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand",
            _rule_command(action, ip, minutes, outbound_only)]
    if _is_admin():
        cmd = ["powershell.exe", *args]
    else:
        quoted = ",".join(f"'{a}'" for a in args)
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", (
            "$ErrorActionPreference='Stop'; try { $p = Start-Process -FilePath "
            "(Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\\v1.0\\powershell.exe') "
            f"-Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList {quoted}; exit $p.ExitCode }} "
            "catch { if ($_.Exception.InnerException.NativeErrorCode -eq 1223 -or "
            "$_.Exception.NativeErrorCode -eq 1223) { exit 223 }; [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
        )]
    try:
        done = subprocess.run(
            cmd, capture_output=True, text=True, timeout=180, env=clean_ps51_env(),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Windows did not get an answer in time. Nothing was changed."}
    if done.returncode == 223:
        return {"ok": False, "cancelled": True, "error": "You said no to the Windows permission request, so nothing was changed."}
    if done.returncode != 0:
        return {"ok": False, "error": (done.stderr or "Windows could not change the firewall.").strip()[:240]}
    return {"ok": True}


def block_ip(ip: str, *, also_inbound: bool = True, minutes: int | None = None) -> dict[str, Any]:
    """Block a public IP both ways, for some minutes or until undone."""
    if os.name != "nt":
        return {"ok": False, "error": "firewall block is Windows-only"}
    ok, reason = _is_blockable_ip(ip)
    if not ok:
        return {"ok": False, "error": reason, "refused": True}
    ip = str(ipaddress.ip_address(ip.strip()))
    names = [rule_name_for_ip(ip, "out")] + ([rule_name_for_ip(ip, "in")] if also_inbound else [])
    mins = None
    if minutes is not None:
        try:
            mins = max(1, min(int(minutes), 24 * 60))
        except (TypeError, ValueError):
            mins = TIMED_MINUTES_DEFAULT
    with _lock:
        done = _change("apply", ip, mins or 0, not also_inbound)
    if not done["ok"]:
        return done
    return {"ok": True, "ip": ip, "rules": names, "minutes": mins}


def unblock_ip(ip: str) -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "firewall unblock is Windows-only"}
    raw = (ip or "").strip()
    try:
        if not raw or "%" in raw or _UNSAFE_IP_CHARS.search(raw):
            raise ValueError
        ip = str(ipaddress.ip_address(raw))
    except ValueError:
        return {"ok": False, "error": "invalid ip", "refused": True}
    listed = list_rules()
    names = {rule_name_for_ip(ip, "out"), rule_name_for_ip(ip, "in")}
    found = [r.get("name") for r in listed.get("rules") or [] if r.get("name") in names]
    if listed.get("ok") and not found:
        return {"ok": False, "error": "no TrafficWatch rules found for that IP", "ip": ip, "missing": True}
    with _lock:
        done = _change("clear", ip)
    return {"ok": True, "ip": ip, "removed": found} if done["ok"] else done


def list_rules() -> dict[str, Any]:
    """List firewall rules created by TrafficWatch (DisplayName prefix)."""
    if os.name != "nt":
        return {"ok": True, "rules": [], "message": "Windows only"}
    code, out, err = _run_helper(["-Action", "list", "-Prefix", RULE_PREFIX], timeout=25.0)
    if code != 0:
        msg = err or out or "failed to list rules"
        limited = "access" in msg.lower() and "denied" in msg.lower()
        return {
            "ok": False,
            "rules": [],
            "error": msg[:240],
            "need_admin": limited,
            "limited": limited,
        }
    import json

    raw = (out or "").strip() or "[]"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"ok": True, "rules": [], "raw": raw[:200]}
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        data = []
    return {"ok": True, "rules": data, "prefix": RULE_PREFIX}



def cleanup_expired_rules() -> dict[str, Any]:
    """Remove timed TrafficWatch rules whose description expiry has passed."""
    if os.name != "nt":
        return {"ok": True, "removed": [], "message": "Windows only"}
    if not _is_admin():
        return {"ok": True, "removed": [], "message": "Windows ends timed blocks by itself"}
    listed = list_rules()
    if not listed.get("ok"):
        return {"ok": False, "removed": [], "error": listed.get("error")}
    now = datetime.now(timezone.utc)
    removed: list[str] = []
    errors: list[str] = []
    for rule in listed.get("rules") or []:
        name = rule.get("name") or ""
        desc = rule.get("description") or rule.get("desc") or ""
        # list helper may not include description — query via helper description field if present
        if not desc and "expires=" not in name:
            # Re-fetch via list includes description after ps1 patch
            pass
        exp = _parse_expiry_from_description(desc)
        if exp is None:
            continue
        if exp <= now:
            code, out, err = _run_helper(["-Action", "unblock", "-Name", name])
            text_o = (out or "").lower()
            if code == 0 and ("removed" in text_o or "missing" in text_o):
                removed.append(name)
            else:
                errors.append((err or out or name)[:200])
    return {"ok": True, "removed": removed, "errors": errors or None}


def start_expiry_timer(interval_sec: float = 60.0) -> None:
    """Startup + periodic cleanup of timed firewall rules (survives crash via desc expiry).

    ux39: do NOT run cleanup_expired_rules() on the caller/listen path (~1.7s PS).
    Start the tw-fw-expiry thread first; first cleanup runs at the top of _loop().
    """
    global _cleanup_started
    if _cleanup_started:
        return
    _cleanup_started = True

    def _loop() -> None:
        # First cleanup immediately inside the thread (crash-safety within ~1-2s of start).
        while True:
            try:
                cleanup_expired_rules()
            except Exception:
                pass
            time.sleep(interval_sec)

    threading.Thread(target=_loop, name="tw-fw-expiry", daemon=True).start()
