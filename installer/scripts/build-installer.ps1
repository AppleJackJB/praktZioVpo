param(
    [string]$BuildDir = '',
    [string]$Configuration = 'Release',
    [string]$Platform = 'Win32'
)

$ErrorActionPreference = 'Stop'
$installerRoot = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $installerRoot

if (-not $BuildDir) {
    $BuildDir = Join-Path $repoRoot "bin\$Platform\$Configuration"
}

$tray = Join-Path $BuildDir 'TrayWin32.exe'
$svc = Join-Path $BuildDir 'TrayWin32Svc.exe'
if (-not (Test-Path $tray) -or -not (Test-Path $svc)) {
    throw "Нет $tray или $svc. Сборка Release Win32."
}

& (Join-Path $PSScriptRoot 'download-redist.ps1')

$iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $iscc) {
    throw "Не найден ISCC.exe"
}

$iss = Join-Path $installerRoot 'ZsoTraySetup.iss'
& $iscc "/DBuildDir=$BuildDir" $iss
