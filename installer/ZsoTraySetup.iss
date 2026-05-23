#define MyAppName "ZSO Tray"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "ZSO"
#define MyServiceName "ZsoTraySvc"
#define MyServiceDisplay "ZSO Tray Service"

#ifndef BuildDir
  #define BuildDir "..\bin\Win32\Release"
#endif

[Setup]
AppId={{8F3C2A91-5B4E-4D6F-9A0C-1E2D3F4A5B6C}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\ZSO\TrayWin32
DefaultGroupName=ZSO Tray
DisableProgramGroupPage=yes
OutputDir=output
OutputBaseFilename=ZsoTraySetup-{#MyAppVersion}-win32
SetupIconFile=
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x86 x64compatible
ArchitecturesInstallIn64BitMode=x86
WizardStyle=modern
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\TrayWin32.exe

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать значок на рабочем столе"; GroupDescription: "Дополнительно:"; Flags: unchecked

[Files]
Source: "{#BuildDir}\TrayWin32.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\TrayWin32Svc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "redist\vc_redist.x86.exe"; DestDir: "{app}\redist"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\TrayWin32.exe"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\TrayWin32.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\redist\vc_redist.x86.exe"; Parameters: "/install /quiet /norestart"; StatusMsg: "Установка Microsoft Visual C++ Runtime (x86)..."; Flags: waituntilterminated; Check: VCRedistNeedsInstall

[UninstallRun]
Filename: "{app}\redist\vc_redist.x86.exe"; Parameters: "/uninstall /quiet /norestart"; RunOnceId: "VCRedistUninstall"; Flags: waituntilterminated; Check: VCRedistUninstallPossible

[Code]
function VCRedistNeedsInstall: Boolean;
var
  Installed: Cardinal;
begin
  if RegQueryDWordValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x86',
    'Installed', Installed) then
  begin
    Result := (Installed = 0);
    Exit;
  end;
  if RegQueryDWordValue(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x86',
    'Installed', Installed) then
    Result := (Installed = 0)
  else
    Result := True;
end;

function VCRedistUninstallPossible: Boolean;
var
  UninstallString: String;
begin
  if RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x86',
    'UninstallString', UninstallString) then
  begin
    Result := True;
    Exit;
  end;
  Result := RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x86',
    'UninstallString', UninstallString);
  if not Result then
    Result := FileExists(ExpandConstant('{app}\redist\vc_redist.x86.exe'));
end;

procedure StopTrayProcesses;
var
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/IM TrayWin32.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure StopAndDeleteService;
var
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/IM TrayWin32Svc.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM TrayWin32.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
  Exec('sc.exe', 'stop {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Exec('sc.exe', 'delete {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure InstallAndStartService;
var
  ResultCode: Integer;
  BinPath: String;
  Params: String;
begin
  BinPath := ExpandConstant('{app}\TrayWin32Svc.exe');
  Params := 'create {#MyServiceName} binPath= "' + BinPath + '" start= auto DisplayName= "{#MyServiceDisplay}" obj= LocalSystem';
  if not Exec('sc.exe', Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    RaiseException('Не удалось зарегистрировать службу Windows.');
  if ResultCode <> 0 then
    RaiseException('sc create завершился с кодом ' + IntToStr(ResultCode));
  Exec('sc.exe', 'start {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    StopTrayProcesses;
    StopAndDeleteService;
  end;
  if CurStep = ssPostInstall then
    InstallAndStartService;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    StopTrayProcesses;
    StopAndDeleteService;
  end;
end;
