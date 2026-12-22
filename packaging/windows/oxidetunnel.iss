; Inno Setup script for the OxideTunnel Windows app.
; Build with packaging\windows\build.ps1 (stages files into dist\stage and runs ISCC).

#define MyAppName "OxideTunnel"
#define MyAppVersion "0.2.1"
#define MyAppPublisher "OxideTunnel contributors"
#define MyAppExeName "oxidetunnel-app.exe"

[Setup]
AppId={{9F3C1D7A-2B64-4E5F-8A10-7C2D4B6E9F31}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\oxidetunnel
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=oxidetunnel-setup-{#MyAppVersion}
SetupIconFile=..\..\assets\oxidetunnel.ico
UninstallDisplayIcon={app}\oxidetunnel.ico
UninstallDisplayName={#MyAppName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Run oxidetunnel in the background at sign-in (recommended)"; GroupDescription: "Startup:"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\..\dist\stage\oxidetunnel.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\stage\oxidetunnel-app.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\stage\run-windows.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\stage\install-task.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\stage\remove-task.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\stage\oxidetunnel.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\oxidetunnel.ico"; Comment: "OxideTunnel dashboard"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\oxidetunnel.ico"; Tasks: desktopicon

[Run]
; Background engine: hidden task that starts at sign-in and restarts if it exits.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\install-task.ps1"""; Flags: runhidden waituntilterminated; Tasks: autostart; StatusMsg: "Registering the background service..."
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\remove-task.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveVpnExitTask"

[UninstallDelete]
Type: filesandordirs; Name: "{app}"
