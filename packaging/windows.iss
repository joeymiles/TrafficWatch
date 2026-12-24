; The Windows installer. build_windows.py prepares the files and runs this.
; It installs for one user, so it needs no administrator password.
; What it puts outside its own folder: a Start menu entry, a desktop shortcut
; if asked, and the entry in Windows Settings. User data is in
; %LOCALAPPDATA%\TrafficWatch and stays through updates.

#ifndef Version
  #error Run build_windows.py
#endif
#define Stage "..\build\windows\stage"

[Setup]
AppId={{7F26C77C-C58F-455F-B988-6454A3001FF8}
AppName=Traffic Watch
AppVersion={#Version}
AppVerName=Traffic Watch {#Version}
AppPublisher=Joey Miles
AppPublisherURL=https://github.com/joeymiles/TrafficWatch
VersionInfoVersion={#Version}
DefaultDirName={localappdata}\Programs\TrafficWatch
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
WizardStyle=modern
SetupIconFile={#Stage}\app\static\trafficwatch.ico
UninstallDisplayIcon={app}\app\static\trafficwatch.ico
UninstallDisplayName=Traffic Watch
OutputDir=..\build\windows
OutputBaseFilename=TrafficWatch-{#Version}-setup
Compression=lzma2/max
SolidCompression=yes
; app\uninstall.ps1 closes a running copy. Closing its window would only hide it.
CloseApplications=no

[Tasks]
Name: map; Description: "Show places on the globe (downloads free map data from DB-IP, about 60 MB)"
Name: desktop; Description: "Add a desktop shortcut"; Flags: unchecked

[InstallDelete]
; Files of an earlier version.
Type: filesandordirs; Name: "{app}\app"
Type: filesandordirs; Name: "{app}\python"
Type: filesandordirs; Name: "{app}\plugin"

[Files]
Source: "{#Stage}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "..\build\windows\MicrosoftEdgeWebview2Setup.exe"; Flags: dontcopy

[Icons]
Name: "{userprograms}\Traffic Watch"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\app\desktop.py"""; WorkingDir: "{app}\app"; IconFilename: "{app}\app\static\trafficwatch.ico"; AppUserModelID: "TrafficWatch.Desktop"
Name: "{userdesktop}\Traffic Watch"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\app\desktop.py"""; WorkingDir: "{app}\app"; IconFilename: "{app}\app\static\trafficwatch.ico"; AppUserModelID: "TrafficWatch.Desktop"; Tasks: desktop

[Run]
Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\app\desktop.py"""; WorkingDir: "{app}\app"; Description: "Open Traffic Watch"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
; Python writes __pycache__ folders next to the files it runs.
Type: filesandordirs; Name: "{app}\app"
Type: filesandordirs; Name: "{app}\python"

[Code]
const
  WebView2Key = 'Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function CleanUp(Arguments: String): Integer;
// Runs app\uninstall.ps1, which handles everything that is not a file of this installer.
begin
  if not Exec(ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\app\uninstall.ps1') + '" -Installed ' + Arguments,
      ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Result) then
    Result := 1;
end;

function HasWebView2: Boolean;
var
  Version: String;
begin
  Result := (RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\' + WebView2Key, 'pv', Version)
    or RegQueryStringValue(HKCU, 'Software\' + WebView2Key, 'pv', Version))
    and (Version <> '') and (Version <> '0.0.0.0');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  if FileExists(ExpandConstant('{app}\app\uninstall.ps1')) and (CleanUp('-StopOnly') <> 0) then
    Result := 'Traffic Watch is still running. Quit it from its icon near the clock, then try again.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Skip: String;
  Code: Integer;
begin
  if CurStep <> ssPostInstall then
    exit;
  // The app reads this file as "do not download the map data".
  Skip := ExpandConstant('{localappdata}\TrafficWatch\geo.skip');
  if WizardIsTaskSelected('map') then
    DeleteFile(Skip)
  else begin
    ForceDirectories(ExtractFileDir(Skip));
    SaveStringToFile(Skip, 'skipped', False);
  end;
  if not HasWebView2 then begin
    WizardForm.StatusLabel.Caption := 'Getting Microsoft WebView2, which shows the window...';
    ExtractTemporaryFile('MicrosoftEdgeWebview2Setup.exe');
    if not Exec(ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'), '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, Code) or not HasWebView2 then
      SuppressibleMsgBox('Microsoft WebView2 could not be installed, and Traffic Watch needs it to show its window. Check the internet connection and run this setup again.', mbError, MB_OK, IDOK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Arguments: String;
  Code: Integer;
begin
  // This step comes after "are you sure" and before anything is removed.
  if CurUninstallStep <> usAppMutexCheck then
    exit;
  if ExpandConstant('{param:DELETEDATA|0}') = '1' then
    Arguments := '-DeleteData'
  else if not UninstallSilent and (MsgBox('Also delete your Traffic Watch history and settings?' + #13#10#13#10 +
      'Yes: delete them for good.' + #13#10 + 'No: keep them, in case you install Traffic Watch again.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES) then
    Arguments := '-DeleteData';
  Code := CleanUp(Arguments);
  if Code = 0 then
    exit;
  if not UninstallSilent then begin
    if Code = 3 then
      MsgBox('Traffic Watch was not removed. It blocked addresses in the Windows Firewall, and removing those blocks needs your permission. Try again and choose Yes when Windows asks.', mbError, MB_OK)
    else
      MsgBox('Traffic Watch was not removed completely. Close it, then try again. Details are in TrafficWatch-uninstall.txt in your temporary files folder.', mbError, MB_OK);
  end;
  Abort;
end;
