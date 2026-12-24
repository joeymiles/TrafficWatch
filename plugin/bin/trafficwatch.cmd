: << 'WINDOWS'
@echo off
rem Runs on Windows as a .cmd file, and on Mac and Linux as a shell script.
rem Traffic Watch writes where it is installed to .trafficwatch each time it starts.
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
"%SystemRoot%\System32\chcp.com" 65001 >nul <nul
set "TW=%USERPROFILE%\.trafficwatch"
if not exist "%TW%\script.txt" (
  echo Traffic Watch was not found on this computer. Install it and open it once, then try again. 1>&2
  exit /b 1
)
set /p PY=<"%TW%\python.txt"
set /p SCRIPT=<"%TW%\script.txt"
"%PY%" "%SCRIPT%" %*
exit /b %ERRORLEVEL%
WINDOWS
tw="$HOME/.trafficwatch"
if [ ! -f "$tw/script.txt" ]; then
  echo "Traffic Watch was not found on this computer. Install it and open it once, then try again." >&2
  exit 1
fi
exec "$(cat "$tw/python.txt")" "$(cat "$tw/script.txt")" "$@"
