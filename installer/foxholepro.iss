; Foxhole Pro installer (Inno Setup 6). Build the exes first, then compile this script:
;   cargo build --release
;   ISCC.exe installer\foxholepro.iss        ->  installer\Output\FoxholePro-Setup-<version>.exe
;
; The installer copies the files and owns the Installed-apps entry and removal. Registering the
; Windows service and pointing DNS at it stays in foxholepro.exe (hidden `install-service`,
; `prepare-upgrade` and `uninstall-service` commands), so `foxholepro on/off` share the same code.
;
; Foxhole Pro replaces the original Foxhole (both need port 53). If Foxhole is installed, this
; installer removes it first, keeping its settings, which the first `install-service` imports.

#define BinDir "..\target\release"
#define AppVersion GetStringFileInfo(BinDir + "\foxholepro.exe", "ProductVersion")
; The original Foxhole's AppId, to find and remove it.
#define FoxholeUninstallKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\{9E57A5C3-1D88-4E68-9BBA-3EC9E345B62D}_is1"

[Setup]
; Never change AppId: it is how upgrades and the uninstaller find an existing install.
AppId={{20673E4F-B438-4D39-A948-32F8C0D1DC04}
AppName=Foxhole Pro
AppVersion={#AppVersion}
AppVerName=Foxhole Pro {#AppVersion}
AppPublisher=Foxhole Pro
AppPublisherURL=https://github.com/FlashFennec22/FoxholePro
UninstallDisplayName=Foxhole Pro DNS Ad Blocker
UninstallDisplayIcon={app}\foxholepro-app.exe
DefaultDirName={autopf}\Foxhole Pro
; No folder choice: always Program Files, which only administrators can write to. The service runs
; foxholepro.exe from this folder as SYSTEM, so a folder other users can write to would let any of
; them replace it (C:\FoxholePro, for one, inherits "Modify" for every signed-in user from C:\).
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 2004: the first version with SetInterfaceDnsSettings.
MinVersion=10.0.19041
SetupIconFile=..\resources\foxholepro.ico
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
OutputDir=Output
OutputBaseFilename=FoxholePro-Setup-{#AppVersion}
VersionInfoVersion={#AppVersion}
VersionInfoDescription=Foxhole Pro DNS ad blocker setup
; Upgrades normally close everything in PrepareToInstall; Restart Manager is the fallback.
CloseApplications=force
RestartApplications=no

[Files]
Source: "{#BinDir}\foxholepro.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\foxholepro-app.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"

[Icons]
Name: "{autoprograms}\Foxhole Pro"; Filename: "{app}\foxholepro-app.exe"; Parameters: "--window"; Comment: "Open Foxhole Pro"

[UninstallDelete]
Type: dirifempty; Name: "{app}"

[Run]
; Runs un-elevated as the user who started Setup. Also runs for silent installs.
Filename: "{app}\foxholepro-app.exe"; Description: "Show the Foxhole Pro icon in the notification area"; Flags: nowait postinstall runasoriginaluser
Filename: "{app}\foxholepro-app.exe"; Parameters: "--window"; Description: "Open Foxhole Pro"; Flags: nowait postinstall runasoriginaluser skipifsilent unchecked

[Code]
var
  WasOff: Boolean;

function RunFoxholePro(const Params: String): Integer;
begin
  if not Exec(ExpandConstant('{app}\foxholepro.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, Result) then
    Result := -1;
end;

// Removes the original Foxhole, keeping its settings for the import. Returns '' on success,
// otherwise the reason to give the user.
function RemoveFoxhole(): String;
var
  Uninstaller: String;
  Code, I: Integer;
begin
  Result := '';
  if not RegQueryStringValue(HKLM, '{#FoxholeUninstallKey}', 'UninstallString', Uninstaller) then
  begin
    // Very early Foxhole versions installed themselves without Inno Setup.
    if RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\Foxhole') then
      Result := 'The original Foxhole is installed, and Foxhole Pro can''t run alongside it. '
        + 'Please uninstall Foxhole from Settings > Apps > Installed apps, then run this installer again.';
    exit;
  end;
  // /SUPPRESSMSGBOXES answers "No" to "Also delete Foxhole's settings?", so they stay for the import.
  if not Exec(RemoveQuotes(Uninstaller), '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    Result := 'The original Foxhole couldn''t be removed (' + SysErrorMessage(Code) + '). '
      + 'Please uninstall it from Settings > Apps > Installed apps, then run this installer again.';
    exit;
  end;
  // Inno's uninstaller hands over to a copy of itself and returns at once; wait for that copy.
  for I := 1 to 240 do
  begin
    if not RegKeyExists(HKLM, '{#FoxholeUninstallKey}') then
      exit;
    Sleep(500);
  end;
  Result := 'Removing the original Foxhole is taking too long. Please uninstall it from '
    + 'Settings > Apps > Installed apps, then run this installer again.';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  StartType: Cardinal;
begin
  Result := RemoveFoxhole();
  if Result <> '' then
    exit;
  // Upgrade of an install whose protection was turned off (`foxholepro off` sets manual start): keep it off.
  WasOff := RegQueryDWordValue(HKLM, 'SYSTEM\CurrentControlSet\Services\FoxholePro', 'Start', StartType) and (StartType >= 3);
  // Upgrade: stop the service (which restores DNS) and close the app so the files can be replaced.
  if FileExists(ExpandConstant('{app}\foxholepro.exe')) then
    if RunFoxholePro('prepare-upgrade') <> 0 then
      RunFoxholePro('off');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if WasOff then
      Code := RunFoxholePro('install-service --off')
    else
      Code := RunFoxholePro('install-service');
    if Code <> 0 then
      SuppressibleMsgBox('Foxhole Pro was installed, but protection could not be turned on (error ' + IntToStr(Code) + ').'
        + #13#10#13#10 + 'Details are in ' + ExpandConstant('{commonappdata}') + '\FoxholePro\foxholepro.log.',
        mbError, MB_OK, IDOK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  // Before any files are removed: stop protection, restore the original DNS settings, close the
  // app and delete the service.
  if CurUninstallStep = usUninstall then
    RunFoxholePro('uninstall-service');

  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{commonappdata}\FoxholePro');
    if DirExists(DataDir) then
      if SuppressibleMsgBox('Also delete Foxhole Pro''s settings, blocklists and logs?',
           mbConfirmation, MB_YESNO, IDNO) = IDYES then
        DelTree(DataDir, True, True, True);
  end;
end;
