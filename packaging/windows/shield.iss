; Coriqo Shield standalone installer for Windows (Inno Setup 6). No Python needed.
;
; Built by scripts/build_shield_standalone.py, which passes:
;   /DAppVersion=<version>  /DSourceDir=<PyInstaller output folder>  /DOutputDir=<dist folder>
;   /DTrayDir=<dotnet publish folder of desktop/windows>  (optional: the tray app)
;
; Silent install (Intune Win32 app, SCCM, a startup script):
;   CoriqoShield-<version>-windows-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
; Silent uninstall:
;   "C:\Program Files\Coriqo Shield\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
;
; It installs for every user: the program in Program Files, the browser helper for Chrome,
; Edge and Chromium (HKLM), and logon entries (HKLM Run): Shield itself;
; `byoai-shield enrol`, which reads the enrolment token IT set in
; HKLM\SOFTWARE\Policies\Coriqo\Shield and does nothing once the user is enrolled;
; `byoai-shield capture`, the capture proxy, which trusts that user's own Shield
; certificate (Windows asks once) and points their system proxy and HTTPS_PROXY at it
; while it runs; and the tray app, when it was built.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6F1C2B8E-3C1D-4E7A-9B2F-C0A1D5E3F4B7}
AppName=Coriqo Shield
AppVersion={#AppVersion}
AppPublisher=Coriqo
DefaultDirName={autopf}\Coriqo Shield
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=CoriqoShield-{#AppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayName=Coriqo Shield
; PrepareToInstall ends Shield itself. Setup's own way also asks every other program that has
; a file of ours open, and gives up when one can't be closed: on Windows for ARM the system's
; translation service (XtaCache) always has.
CloseApplications=no
#ifdef SignTool
; build_shield_standalone.py passes /Scoriqo=<sign command> when signing is set up.
SignTool=coriqo
SignedUninstaller=yes
#endif

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
#ifdef TrayDir
Source: "{#TrayDir}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
#endif

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Coriqo Shield"; ValueData: """{app}\byoai-shield.exe"""; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Coriqo Shield enrol"; ValueData: """{app}\byoai-shield.exe"" enrol --jitter-seconds 120"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Coriqo Shield capture"; ValueData: """{app}\byoai-shield.exe"" capture"; Flags: uninsdeletevalue
#ifdef TrayDir
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Coriqo Shield tray"; ValueData: """{app}\CoriqoShieldTray.exe"""; Flags: uninsdeletevalue
#endif

[Run]
Filename: "{app}\byoai-shield.exe"; Parameters: "install-native-host --system"; Flags: runhidden waituntilterminated
; The computer's capture CA, trusted machine-wide and valid for AI hosts only, so no user
; is asked to trust a certificate (shield_machine_ca).
Filename: "{app}\byoai-shield.exe"; Parameters: "capture --install-machine-ca"; Flags: runhidden waituntilterminated
; Claude Code's hooks, as a file of our own in C:\Program Files\ClaudeCode\managed-settings.d
; (shield_claude_hook). A failure is ignored: Shield then reads Claude Code's session files.
Filename: "{app}\byoai-shield.exe"; Parameters: "hook claude-code --install-managed"; Flags: runhidden waituntilterminated
; Start Shield, the capture and the tray again for the person who installed or upgraded, so
; they need not sign out. As SYSTEM (Intune) a first install leaves it to the next logon, and
; an upgrade starts Shield again in each signed-in person's session: it was ended to replace it,
; and their proxy still points at its capture.
Filename: "{app}\byoai-shield.exe"; Parameters: "relaunch"; Flags: runhidden waituntilterminated; Check: IsSystemUpgrade; AfterInstall: NoteRelaunched
Filename: "{app}\byoai-shield.exe"; Flags: runasoriginaluser nowait runhidden; Check: not IsSystemAccount
Filename: "{app}\byoai-shield.exe"; Parameters: "capture"; Flags: runasoriginaluser nowait runhidden; Check: not IsSystemAccount
#ifdef TrayDir
Filename: "{app}\CoriqoShieldTray.exe"; Flags: runasoriginaluser nowait; Check: not IsSystemAccount
#endif

[UninstallRun]
; Put the proxy settings back first, then end every Shield process. Only the user who runs
; the uninstall gets theirs back here; another user signed in at the time keeps pointing at
; the stopped proxy until they turn it off in Settings > Proxy (known gap, see the PR).
Filename: "{app}\byoai-shield.exe"; Parameters: "capture --stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopCapture"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM byoai-shield.exe"; Flags: runhidden waituntilterminated; RunOnceId: "StopShield"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM CoriqoShieldTray.exe"; Flags: runhidden waituntilterminated; RunOnceId: "StopTray"
Filename: "{app}\byoai-shield.exe"; Parameters: "install-native-host --system --uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveHost"
Filename: "{app}\byoai-shield.exe"; Parameters: "hook claude-code --remove-managed"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveClaudeHooks"
Filename: "{app}\byoai-shield.exe"; Parameters: "capture --remove-machine-ca"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveCA"

[Code]
function IsSystemAccount: Boolean;
begin
  // By its profile folder: the account's name is translated on some Windows languages.
  Result := Pos('\config\systemprofile', Lowercase(GetEnv('USERPROFILE'))) > 0;
end;

var
  Upgrading, CanRelaunch, Relaunched: Boolean;

procedure NoteRelaunched;
begin
  Relaunched := True;
end;

function IsSystemUpgrade: Boolean;
begin
  Result := Upgrading and IsSystemAccount;
end;

function ShieldRunning: Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{cmd}'), '/C tasklist /FI "IMAGENAME eq byoai-shield.exe" | find /I "byoai-shield.exe"',
    '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

procedure EndShield;
var
  Code: Integer;
begin
  if IsSystemAccount then
  begin
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CoriqoShieldTray.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM byoai-shield.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end
  else
  begin
    // This person's only, by name: setup started from an elevated program has no "original user"
    // with fewer rights, and someone else's proxy can't be put right from here.
    ExecAsOriginalUser(ExpandConstant('{cmd}'), '/C taskkill /F /FI "USERNAME eq %USERNAME%" /IM CoriqoShieldTray.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
    ExecAsOriginalUser(ExpandConstant('{cmd}'), '/C taskkill /F /FI "USERNAME eq %USERNAME%" /IM byoai-shield.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;

// An upgrade replaces byoai-shield.exe while the capture runs. Ending it by force would
// leave the user's proxy pointing at a closed port (no internet), so stop it the clean
// way first: `capture --stop` ends it and puts that user's proxy settings back. As SYSTEM
// (a silent upgrade) it can't reach theirs: `relaunch` starts their capture again instead.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code, I: Integer;
  Exe, Old: String;
begin
  Result := '';
  Exe := ExpandConstant('{autopf}\Coriqo Shield\byoai-shield.exe');
  Upgrading := FileExists(Exe);
  // What `relaunch` would find if this upgrade fails: 0.1 would take the word for a file name
  // and run as SYSTEM.
  CanRelaunch := RegQueryStringValue(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6F1C2B8E-3C1D-4E7A-9B2F-C0A1D5E3F4B7}_is1',
    'DisplayVersion', Old) and (Pos('0.1.', Old) <> 1);
  if not Upgrading then
    Exit;
  if IsSystemAccount then
    Exec(Exe, 'capture --stop', '', SW_HIDE, ewWaitUntilTerminated, Code)
  else
    ExecAsOriginalUser(Exe, 'capture --stop', '', SW_HIDE, ewWaitUntilTerminated, Code);
  // Claude Code's hook and the browser's helper are this program too, and start at any moment.
  for I := 1 to 10 do
  begin
    EndShield;
    Sleep(300);
    if not ShieldRunning then
      Exit;
  end;
  // Stop before any file is replaced: half an upgrade is worse than none.
  Result := 'Coriqo Shield is still in use, perhaps by someone else signed in to this computer. '
    + 'Ask them to sign out, then run this again.';
end;

// A silent upgrade that failed after ending everyone's Shield: start the one that is there again.
procedure DeinitializeSetup;
var
  Code: Integer;
  Exe: String;
begin
  Exe := ExpandConstant('{autopf}\Coriqo Shield\byoai-shield.exe');
  if IsSystemUpgrade and CanRelaunch and not Relaunched and FileExists(Exe) then
    Exec(Exe, 'relaunch', '', SW_HIDE, ewNoWait, Code);
end;
