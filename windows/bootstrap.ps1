<#
  One-line install/upgrade straight from GitHub (no zip to copy around).
  In an elevated PowerShell:

    irm https://raw.githubusercontent.com/missingo2141/idrac-hub/main/windows/bootstrap.ps1 | iex

  Downloads the latest version and runs windows\install.ps1 (which keeps your data on upgrades).
  Options: set them as variables first, e.g.
    $Port = 9444; $AutoUpdate = $true; irm https://raw.githubusercontent.com/missingo2141/idrac-hub/main/windows/bootstrap.ps1 | iex
#>
# (no param() block: this is meant to be piped into iex)
if (-not $Repo) { $Repo = "missingo2141/idrac-hub" }
if (-not $Branch) { $Branch = "main" }
if (-not $Port) { $Port = 9443 }
if (-not $InstallDir) { $InstallDir = "C:\iDRACHub" }
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = "SilentlyContinue"
$h = @{ "User-Agent" = "idrac-hub" }
$c = Invoke-RestMethod -Headers $h "https://api.github.com/repos/$Repo/commits/$Branch"
$tmp = Join-Path $env:TEMP ("idrachub-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
Invoke-WebRequest -UseBasicParsing -Headers $h "https://codeload.github.com/$Repo/zip/$($c.sha)" -OutFile "$tmp\repo.zip"
Expand-Archive "$tmp\repo.zip" -DestinationPath $tmp -Force
$src = Get-ChildItem $tmp -Directory -Recurse | Where-Object { Test-Path (Join-Path $_.FullName "windows\install.ps1") } | Select-Object -First 1
@{ sha = $c.sha; date = $c.commit.committer.date; message = (($c.commit.message -split "`n")[0]); installed = (Get-Date).ToString("s") } |
    ConvertTo-Json | Set-Content -Path (Join-Path $src.FullName "VERSION.json") -Encoding UTF8
& (Join-Path $src.FullName "windows\install.ps1") -InstallDir $InstallDir -Port $Port -Repo $Repo -Branch $Branch -AutoUpdate:([bool]$AutoUpdate)
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
