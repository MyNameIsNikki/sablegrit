# One-line install for Windows:
#   irm https://raw.githubusercontent.com/MyNameIsNikki/sablegrit/main/install.ps1 | iex
# Pick a version with $env:SABLEGRIT_VERSION = "0.9.0"; verifies SHA256SUMS.txt.
$ErrorActionPreference = "Stop"
$repo = "MyNameIsNikki/sablegrit"
$asset = "sablegrit-windows-x86_64.exe"
$dir = if ($env:SABLEGRIT_HOME) { $env:SABLEGRIT_HOME } else { Join-Path $env:LOCALAPPDATA "Sablegrit" }
$ver = "$($env:SABLEGRIT_VERSION)".Trim().TrimStart("v")
$api = if ($ver) { "https://api.github.com/repos/$repo/releases/tags/v$ver" } else { "https://api.github.com/repos/$repo/releases/latest" }

New-Item -ItemType Directory -Force -Path $dir | Out-Null
$release = Invoke-RestMethod $api -Headers @{ "User-Agent" = "sablegrit-installer" }
$found = $release.assets | Where-Object { $_.name -eq $asset }
if (-not $found) { throw "asset $asset not found in $($release.tag_name)" }
$sums = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" }
if (-not $sums) { throw "SHA256SUMS.txt not found in $($release.tag_name)" }

$tmp = Join-Path $env:TEMP "sablegrit-download.exe"
$tmpSums = Join-Path $env:TEMP "sablegrit-SHA256SUMS.txt"
Invoke-WebRequest -UseBasicParsing $found.browser_download_url -OutFile $tmp
Invoke-WebRequest -UseBasicParsing $sums.browser_download_url -OutFile $tmpSums
$line = Get-Content $tmpSums | Where-Object { $_ -match "\s$([regex]::Escape($asset))$" } | Select-Object -First 1
if (-not $line) { throw "no checksum entry for $asset" }
$want = ($line -split "\s+")[0].ToLower()
$got = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
if ($got -ne $want) { Remove-Item -Force $tmp, $tmpSums; throw "sha256 mismatch for $asset (got $got, want $want)" }
Remove-Item -Force $tmpSums
Move-Item -Force $tmp (Join-Path $dir "sablegrit.exe")

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$dir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$dir", "User")
    $env:Path = "$env:Path;$dir"
}
Write-Host "sablegrit $($release.tag_name) -> $dir\sablegrit.exe (sha256 verified)"
& (Join-Path $dir "sablegrit.exe") --version
