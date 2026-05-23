$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$destDir = Join-Path $root 'installer\redist'
$dest = Join-Path $destDir 'vc_redist.x86.exe'
$url = 'https://aka.ms/vs/17/release/vc_redist.x86.exe'

New-Item -ItemType Directory -Force -Path $destDir | Out-Null
if (Test-Path $dest) {
    $len = (Get-Item $dest).Length
    if ($len -gt 1MB) { exit 0 }
}
Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
