# One-line install for Windows:
#   irm https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.ps1 | iex
$ErrorActionPreference = "Stop"
$repo = "MyNameIsNikki/sablegrit"
$asset = "sablegrit-windows-x86_64.exe"
$dir = Join-Path $env:LOCALAPPDATA "Sablegrit"

New-Item -ItemType Directory -Force -Path $dir | Out-Null
$release = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" `
    -Headers @{ "User-Agent" = "sablegrit-installer" }
$found = $release.assets | Where-Object { $_.name -eq $asset }
if (-not $found) { throw "asset $asset not found in $($release.tag_name)" }

$tmp = Join-Path $env:TEMP "sablegrit-download.exe"
Invoke-WebRequest -UseBasicParsing $found.browser_download_url -OutFile $tmp
Move-Item -Force $tmp (Join-Path $dir "sablegrit.exe")

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$dir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$dir", "User")
    $env:Path = "$env:Path;$dir"
}
Write-Host "sablegrit $($release.tag_name) -> $dir\sablegrit.exe"
& (Join-Path $dir "sablegrit.exe") --version
