; Inno Setup user-scope installer for Minuki CLI & Minuki Clipboard Guard (no UAC/admin required).
; Build with: iscc /DMyAppVersion=0.4.1 packaging\windows\minuki.iss

#ifndef MyAppVersion
  #define MyAppVersion "0.4.1"
#endif

[Setup]
AppId={{8D6B4F7A-9C31-4E53-B1F2-9A74E6B8C101}
AppName=Minuki
AppVersion={#MyAppVersion}
AppPublisher=Tirion
AppPublisherURL=https://tirion.tools/minuki
AppSupportURL=https://github.com/tirion-tools/minuki
DefaultDirName={localappdata}\Programs\Minuki
DefaultGroupName=Minuki
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputBaseFilename=minuki-{#MyAppVersion}-windows-x86_64-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Tasks]
Name: "autostart"; Description: "Start Minuki Clipboard Guard automatically when signing in"; GroupDescription: "Protection:"; Flags: checkedonce
Name: "pshook"; Description: "Install PowerShell PSReadLine Enter-key pre-exec hook"; GroupDescription: "Protection:"; Flags: checkedonce
Name: "updatecheck"; Description: "Check weekly for signed Minuki updates (notify only)"; GroupDescription: "Protection:"; Flags: checkedonce

[Files]
Source: "..\..\target\release\minuki.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\minuki-guard.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Minuki Clipboard Guard"; Filename: "{app}\minuki-guard.exe"
Name: "{group}\Uninstall Minuki"; Filename: "{uninstallexe}"

[Registry]
; User-scope autostart (HKCU\...\Run — no admin required)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "MinukiGuard"; ValueData: """{app}\minuki-guard.exe"" run"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\minuki.exe"; Parameters: "install-hooks --shell powershell --bin ""{app}\minuki.exe"""; Tasks: pshook; Flags: runhidden waituntilterminated
Filename: "{app}\minuki.exe"; Parameters: "install-updater --mode check --bin ""{app}\minuki.exe"""; Tasks: updatecheck; Flags: runhidden waituntilterminated
Filename: "{app}\minuki-guard.exe"; Parameters: "run"; Description: "Launch Minuki Clipboard Guard now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM minuki-guard.exe /F"; Flags: runhidden; RunOnceId: "StopMinukiGuard"
Filename: "{app}\minuki.exe"; Parameters: "uninstall-hooks --shell powershell"; Flags: runhidden; RunOnceId: "RemoveMinukiPsHook"
Filename: "{app}\minuki.exe"; Parameters: "uninstall-updater"; Flags: runhidden; RunOnceId: "RemoveMinukiUpdater"
