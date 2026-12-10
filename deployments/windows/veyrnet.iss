#ifndef Version
  #error Supply /DVersion=v...
#endif
#ifndef BinaryDirectory
  #error Supply /DBinaryDirectory=...
#endif
#ifndef ReleaseDirectory
  #error Supply /DReleaseDirectory=...
#endif

[Setup]
AppId=Veyrnet.Agent
AppName=Veyrnet
AppVersion={#Version}
AppPublisher=Umut Şensöz
AppPublisherURL=https://zelrah.dev
AppSupportURL=https://github.com/usensoz/veyrnet/issues
AppCopyright=Copyright (C) 2026 Umut Şensöz
DefaultDirName={autopf}\Veyrnet
DisableDirPage=yes
DisableProgramGroupPage=yes
DefaultGroupName=Veyrnet
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SetupLogging=yes
CloseApplications=no
RestartApplications=no
OutputDir={#ReleaseDirectory}
OutputBaseFilename=veyrnet-{#Version}-windows-amd64-setup
LicenseFile=..\..\LICENSE
Compression=lzma2

[Types]
Name: "standard"; Description: "Headless agent and CLI"
Name: "desktop"; Description: "Agent, CLI and Windows desktop"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "agent"; Description: "Veyrnet agent and CLI"; Types: standard desktop custom; Flags: fixed
Name: "desktop"; Description: "Veyrnet desktop"; Types: desktop

[Files]
Source: "{#BinaryDirectory}\veyrnet.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinaryDirectory}\veyrnet-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinaryDirectory}\veyrnet-gui.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: desktop
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Veyrnet"; Filename: "{app}\veyrnet-gui.exe"; Components: desktop

[Code]
const
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\VeyrNetAgent';
  ReparsePoint = $400;
  InvalidAttributes = $FFFFFFFF;

var
  ServiceExists: Boolean;

function GetFileAttributes(Name: String): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function SafePath(const Name: String): Boolean;
var
  Attributes: LongWord;
begin
  Attributes := GetFileAttributes(Name);
  Result := (Attributes = InvalidAttributes) or ((Attributes and ReparsePoint) = 0);
end;

function OwnService(): Boolean;
var
  ImagePath, AgentPath: String;
begin
  AgentPath := '"' + ExpandConstant('{app}\veyrnet-agent.exe') + '"';
  Result := RegQueryStringValue(HKLM, ServiceKey, 'ImagePath', ImagePath) and
    ((CompareText(ImagePath, AgentPath) = 0) or
     (CompareText(ImagePath, AgentPath + ' --ca "' + ExpandConstant('{app}\controller-ca.pem') + '"') = 0));
end;

function RunCommand(const Exe, Args: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant(Exe), Args, '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := Result and (Code = 0);
  Log(Exe + ' returned ' + IntToStr(Code));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\Veyrnet')) <> 0 then
    Result := 'Veyrnet must be installed in Program Files.'
  else if not (SafePath(ExpandConstant('{app}')) and
               SafePath(ExpandConstant('{app}\veyrnet.exe')) and
               SafePath(ExpandConstant('{app}\veyrnet-agent.exe')) and
               SafePath(ExpandConstant('{app}\veyrnet-gui.exe')) and
               SafePath(ExpandConstant('{app}\controller-ca.pem')) and
               SafePath(ExpandConstant('{app}\LICENSE')) and
               SafePath(ExpandConstant('{app}\THIRD_PARTY_NOTICES.md')) and
               SafePath(ExpandConstant('{app}\licenses'))) then
    Result := 'An installation path is a Windows reparse point.';
  if Result <> '' then exit;
  ServiceExists := RegKeyExists(HKLM, ServiceKey);
  if ServiceExists and not OwnService() then
    Result := 'The existing Veyrnet service uses a custom executable or configuration path.'
  else if ServiceExists and not RunCommand('{sys}\WindowsPowerShell\v1.0\powershell.exe',
    '-NoProfile -NonInteractive -Command "Stop-Service VeyrNetAgent -ErrorAction Stop"') then
    Result := 'Could not stop the existing Veyrnet agent.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then exit;
  if not ServiceExists then
    if not RunCommand('{sys}\sc.exe',
      'create VeyrNetAgent binPath= "\"' + ExpandConstant('{app}\veyrnet-agent.exe') +
      '\"" start= auto DisplayName= "Veyrnet Agent"') then
      RaiseException('Could not register the Veyrnet agent service.');
  if not RunCommand('{sys}\sc.exe', 'failure VeyrNetAgent reset= 86400 actions= restart/5000/restart/15000') then
    RaiseException('Could not configure Veyrnet service recovery.');
  if not RunCommand('{sys}\sc.exe', 'failureflag VeyrNetAgent 1') then
    RaiseException('Could not configure Veyrnet failure recovery behavior.');
  if not RunCommand('{sys}\WindowsPowerShell\v1.0\powershell.exe',
    '-NoProfile -NonInteractive -Command "Start-Service VeyrNetAgent -ErrorAction Stop"') then
    RaiseException('Could not start the Veyrnet agent. Inspect the installation log and Windows service events.');
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  if not RegKeyExists(HKLM, ServiceKey) then exit;
  if RegKeyExists(HKLM, ServiceKey) and not OwnService() then begin
    MsgBox('The service executable or configuration path was changed. Restore the installed service path before removing Veyrnet.', mbError, MB_OK);
    Result := False;
    exit;
  end;
  Result := RunCommand('{sys}\WindowsPowerShell\v1.0\powershell.exe',
    '-NoProfile -NonInteractive -Command "Stop-Service VeyrNetAgent -ErrorAction Stop"');
  if Result then Result := RunCommand('{sys}\sc.exe', 'delete VeyrNetAgent');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
const
  StartupKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
var
  Desktop: String;
begin
  if CurUninstallStep = usPostUninstall then
    if RegQueryStringValue(HKCU, StartupKey, 'Veyrnet', Desktop) and
       (CompareText(Desktop, '"' + ExpandConstant('{app}\veyrnet-gui.exe') + '"') = 0) then
      RegDeleteValue(HKCU, StartupKey, 'Veyrnet');
end;
