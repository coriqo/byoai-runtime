; Coriqo Shield standalone installer for Windows (Inno Setup 6). No Python needed.
;
; Built by scripts/build_shield_standalone.py, which passes:
;   /DAppVersion=<version>  /DSourceDir=<PyInstaller output folder>  /DOutputDir=<dist folder>
;
; Silent install (Intune Win32 app, SCCM, a startup script):
;   CoriqoShield-<version>-windows-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
; Silent uninstall:
;   "C:\Program Files\Coriqo Shield\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
;
; It installs for every user: the program in Program Files, the browser helper for Chrome,
; Edge and Chromium (HKLM), and two logon entries (HKLM Run): Shield itself, and
; `byoai-shield enrol`, which reads the enrolment token IT set in
; HKLM\SOFTWARE\Policies\Coriqo\Shield and does nothing once the user is enrolled.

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
CloseApplications=force

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Coriqo Shield"; ValueData: """{app}\byoai-shield.exe"""; Flags: uninsdeletevalue
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Coriqo Shield enrol"; ValueData: """{app}\byoai-shield.exe"" enrol --jitter-seconds 120"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\byoai-shield.exe"; Parameters: "install-native-host --system"; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM byoai-shield.exe"; Flags: runhidden waituntilterminated; RunOnceId: "StopShield"
Filename: "{app}\byoai-shield.exe"; Parameters: "install-native-host --system --uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveHost"
