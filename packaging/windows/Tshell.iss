; Inno Setup script producing a single self-contained Tshell installer .exe.
;
; Build with:
;   ISCC.exe /DSourceBinary=<path to tshell-agent.exe> /DSourceUi=<path to frontend\dist> packaging\windows\Tshell.iss
;
; The installer deliberately does NOT register the background service. That path
; runs as SYSTEM, needs a reviewed configuration with a real bearer token, and is
; handled by Install-Tshell.ps1, which validates the configuration before
; registering anything. Shipping a one-click SYSTEM service with a generated
; config would be the kind of silent, unverified privileged install this project
; explicitly avoids.

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif
#ifndef SourceBinary
  #define SourceBinary "..\..\target\release\tshell-agent.exe"
#endif
#ifndef SourceUi
  #define SourceUi "..\..\frontend\dist"
#endif

[Setup]
AppId={{9F1C6C2E-3F1E-4C77-9D5B-1B3A0E8C7A21}
AppName=Tshell Endpoint Security
AppVersion={#AppVersion}
AppPublisher=Tshell Endpoint Security contributors
DefaultDirName={autopf}\Tshell
DefaultGroupName=Tshell Endpoint Security
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputBaseFilename=Tshell-Endpoint-Security-{#AppVersion}-x86_64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; The agent binds loopback only and needs no elevation to run interactively,
; but writing under Program Files does.
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName=Tshell Endpoint Security
UninstallDisplayIcon={app}\tshell-agent.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"

[Tasks]
; Off by default: an endpoint tool should not plant a desktop icon uninvited.
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; \
  GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "quicklaunchicon"; Description: "{cm:CreateQuickLaunchIcon}"; \
  GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceBinary}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceUi}\*"; DestDir: "{app}\ui"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\config\rules.json"; DestDir: "{app}\config"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "Install-Tshell.ps1"; DestDir: "{app}\packaging"; Flags: ignoreversion
Source: "Remove-Tshell.ps1"; DestDir: "{app}\packaging"; Flags: ignoreversion

[Dirs]
; Private data root. Inheritance is stripped and only SYSTEM and the built-in
; Administrators group are granted access, matching the service install.
Name: "{commonappdata}\Tshell"; Permissions: ""
Name: "{commonappdata}\Tshell\config"; Permissions: ""
Name: "{commonappdata}\Tshell\quarantine"; Permissions: ""

[Icons]
Name: "{group}\Tshell Endpoint Security"; Filename: "{app}\tshell-agent.exe"; \
  Parameters: "--config ""{commonappdata}\Tshell\config\tshell.toml"" serve --window"; \
  WorkingDir: "{app}"
Name: "{group}\Uninstall Tshell Endpoint Security"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Tshell Endpoint Security"; Filename: "{app}\tshell-agent.exe"; \
  Parameters: "--config ""{commonappdata}\Tshell\config\tshell.toml"" serve --window"; \
  WorkingDir: "{app}"; Tasks: desktopicon
Name: "{userappdata}\Microsoft\Internet Explorer\Quick Launch\Tshell Endpoint Security"; \
  Filename: "{app}\tshell-agent.exe"; \
  Parameters: "--config ""{commonappdata}\Tshell\config\tshell.toml"" serve --window"; \
  WorkingDir: "{app}"; Tasks: quicklaunchicon

[Run]
Filename: "{app}\tshell-agent.exe"; \
  Parameters: "--config ""{commonappdata}\Tshell\config\tshell.toml"" serve --window"; \
  Description: "Open the Tshell dashboard"; \
  Flags: postinstall nowait skipifsilent

[Code]
// Write a starter configuration only if the operator does not already have one,
// so reinstalling never overwrites a reviewed policy or a live bearer token.
procedure WriteDefaultConfigIfMissing();
var
  ConfigDir, ConfigPath, DataRoot, AppDir: String;
  Lines: TArrayOfString;
begin
  DataRoot := ExpandConstant('{commonappdata}\Tshell');
  ConfigDir := DataRoot + '\config';
  ConfigPath := ConfigDir + '\tshell.toml';
  AppDir := ExpandConstant('{app}');
  if FileExists(ConfigPath) then
    Exit;

  ForceDirectories(ConfigDir);
  SetArrayLength(Lines, 22);
  Lines[0]  := '# Tshell Endpoint Security configuration.';
  Lines[1]  := '# Written by the installer only when no configuration existed.';
  Lines[2]  := '';
  Lines[3]  := '[server]';
  Lines[4]  := 'bind = "127.0.0.1:8765"';
  Lines[5]  := '# The desktop window injects an ephemeral token, so none is needed';
  Lines[6]  := '# here. A non-interactive SYSTEM service DOES require one: set a';
  Lines[7]  := '# unique random value of at least 32 non-whitespace characters';
  Lines[8]  := '# before running packaging\Install-Tshell.ps1.';
  Lines[9]  := '# bearer_token = ""';
  Lines[10] := 'allowed_origins = []';
  Lines[11] := 'ui_dir = "' + AddBackslash(AppDir) + 'ui"';
  Lines[12] := 'event_capacity = 2000';
  Lines[13] := '';
  Lines[14] := '[paths]';
  Lines[15] := 'quarantine_dir = "' + DataRoot + '\quarantine"';
  Lines[16] := 'rules_file = "' + AddBackslash(AppDir) + 'config\rules.json"';
  Lines[17] := '# Add explicit directories to observe. An empty list keeps the';
  Lines[18] := '# agent in on-demand-only mode and it will report `degraded`.';
  Lines[19] := 'watch_paths = []';
  Lines[20] := '';
  Lines[21] := '';
  SaveStringsToFile(ConfigPath, Lines, False);
end;

// Strip inheritance and grant only SYSTEM and Administrators, so an
// unprivileged local account cannot read the quarantine store or the token.
procedure LockDownDataRoot();
var
  DataRoot: String;
  ResultCode: Integer;
begin
  DataRoot := ExpandConstant('{commonappdata}\Tshell');
  Exec(ExpandConstant('{sys}\icacls.exe'),
       '"' + DataRoot + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /T /C /Q',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    WriteDefaultConfigIfMissing();
    LockDownDataRoot();
  end;
end;

[UninstallDelete]
Type: filesandordirs; Name: "{app}\ui"

[Messages]
; Keep the scope claim visible at the point of install rather than only in docs.
WelcomeLabel2=This installs the portable Tshell agent: static file scanning, periodic filesystem observation, and reversible quarantine, with a local dashboard.%n%nIt is not a kernel pre-execution blocker and does not replace a full anti-malware product.%n%nThe background SYSTEM service is not registered here; use packaging\Install-Tshell.ps1 for that.
