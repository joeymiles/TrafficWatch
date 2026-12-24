"""Run a small PowerShell script as administrator, after Windows asks the user.

The script travels inside the command itself. It is never read from a file,
because any program of this user could change a file while Windows is asking.
"""
from __future__ import annotations

import base64

CANCELLED = 223  # exit code when the user says no to Windows

# Modules load only from the Windows folder, for the same reason. No command may
# run before that is set: even Join-Path would look for its module first.
PREAMBLE = r"""
$ErrorActionPreference = 'Stop'
$home51 = [IO.Path]::Combine([Environment]::GetFolderPath('System'), 'WindowsPowerShell\v1.0')
$env:PSModulePath = [IO.Path]::Combine($home51, 'Modules')
"""


def encode(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def arguments(encoded: str) -> list[str]:
    return ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded]


def command(encoded: str, wait_ms: int = -1) -> list[str]:
    """The command that asks. It exits with the script's own exit code, with
    CANCELLED, or with 0 if the script is still running after wait_ms."""
    quoted = ",".join(f"'{a}'" for a in arguments(encoded))
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", (
        "$ErrorActionPreference='Stop'; try { $p = Start-Process -FilePath "
        "(Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\\v1.0\\powershell.exe') "
        f"-Verb RunAs -WindowStyle Hidden -PassThru -ArgumentList {quoted}; "
        f"if ($p.WaitForExit({int(wait_ms)})) {{ exit $p.ExitCode }}; exit 0 }} "
        "catch { if ($_.Exception.InnerException.NativeErrorCode -eq 1223 -or "
        f"$_.Exception.NativeErrorCode -eq 1223) {{ exit {CANCELLED} }}; "
        "[Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
    )]
