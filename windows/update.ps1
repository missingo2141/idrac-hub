<#
  iDRAC Hub - update from GitHub.

  Downloads the latest copy of the repo named in update.json, replaces the app's code (data\ is never
  touched), updates Python packages and restarts the hub. If the new version doesn't come up within
  90 seconds the previous version is restored and started again.

  Runs from:
    - Settings > Updates > "Update now" in the web UI   (scheduled task "iDRAC Hub-UpdateNow")
    - every night if auto-update is on                  (scheduled task "iDRAC Hub-AutoUpdate")
    - by hand:  powershell -ExecutionPolicy Bypass -File C:\iDRACHub\windows\update.ps1 [-Force]
#>
param([switch]$Force, [string]$InstallDir = "", [switch]$FromTemp)

$ErrorActionPreference = "Stop"
if (-not $InstallDir) { $InstallDir = Split-Path -Parent $PSScriptRoot }
$Data = Join-Path $InstallDir "data"
New-Item -ItemType Directory -Force -Path $Data | Out-Null
$Log = Join-Path $Data "update.log"
function Log($m) { $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $m"; Add-Content -Path $Log -Value $line; Write-Host $line }

# This script lives in windows\, which the update replaces - so run from a temp copy.
if (-not $FromTemp) {
    $tmpScript = Join-Path $env:TEMP ("idrachub-update-" + [guid]::NewGuid().ToString("N") + ".ps1")
    Copy-Item $PSCommandPath $tmpScript
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $tmpScript, "-InstallDir", $InstallDir, "-FromTemp")
    if ($Force) { $argList += "-Force" }
    & powershell.exe @argList
    $code = $LASTEXITCODE
    Remove-Item $tmpScript -ErrorAction SilentlyContinue
    exit $code
}

$TaskName = "iDRAC Hub"
$CodeItems = "app", "static", "vendor", "windows", "serve.py", "requirements.txt", "README.md"

function Stop-Hub {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep 1
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
        Where-Object { $_.CommandLine -like "*$InstallDir*serve.py*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep 2
}
function Start-HubAndWait($port) {
    Start-ScheduledTask -TaskName $TaskName
    for ($i = 0; $i -lt 45; $i++) {
        Start-Sleep 2
        if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { return $true }
    }
    return $false
}

$tmp = $null
$port = 9443
try {
    $conf = Get-Content (Join-Path $InstallDir "update.json") -Raw | ConvertFrom-Json
    $repo = $conf.repo
    $branch = if ($conf.branch) { $conf.branch } else { "main" }
    $port = if ($conf.port) { [int]$conf.port } else { 9443 }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = "SilentlyContinue"
    $headers = @{ "User-Agent" = "idrac-hub" }

    # 1. anything new?
    $latest = Invoke-RestMethod -Headers $headers "https://api.github.com/repos/$repo/commits/$branch"
    $verFile = Join-Path $InstallDir "VERSION.json"
    $current = $null
    if (Test-Path $verFile) { $current = (Get-Content $verFile -Raw | ConvertFrom-Json).sha }
    if (-not $Force -and $current -eq $latest.sha) { Log "Up to date ($($latest.sha.Substring(0,7)))."; exit 0 }
    Log "Updating $repo@$branch to $($latest.sha.Substring(0,7)): $(($latest.commit.message -split "`n")[0])"

    # 2. download + unpack + sanity check
    $tmp = Join-Path $env:TEMP ("idrachub-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    $zip = Join-Path $tmp "repo.zip"
    Invoke-WebRequest -UseBasicParsing -Headers $headers "https://codeload.github.com/$repo/zip/$($latest.sha)" -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    $src = Get-ChildItem -Path $tmp -Directory -Recurse |
        Where-Object { (Test-Path (Join-Path $_.FullName "serve.py")) -and (Test-Path (Join-Path $_.FullName "app\main.py")) } |
        Select-Object -First 1
    if (-not $src) { throw "No serve.py + app\main.py found in $repo@$branch" }
    $src = $src.FullName
    if (-not (Test-Path (Join-Path $src "static\app.js"))) { throw "Downloaded copy looks incomplete; not updating." }

    # 3. back up current code, stop, copy new code
    $backup = Join-Path $Data "previous-version"
    if (Test-Path $backup) { Remove-Item $backup -Recurse -Force }
    New-Item -ItemType Directory -Path $backup | Out-Null
    foreach ($item in $CodeItems + "VERSION.json") {
        $p = Join-Path $InstallDir $item
        if (Test-Path $p) { Copy-Item $p (Join-Path $backup $item) -Recurse -Force }
    }
    Stop-Hub
    foreach ($item in $CodeItems) {
        $from = Join-Path $src $item
        if (Test-Path $from) {
            $to = Join-Path $InstallDir $item
            if (Test-Path $to) { Remove-Item $to -Recurse -Force }
            Copy-Item $from $to -Recurse -Force
        }
    }
    @{ sha = $latest.sha; date = $latest.commit.committer.date; message = (($latest.commit.message -split "`n")[0]); installed = (Get-Date).ToString("s") } |
        ConvertTo-Json | Set-Content -Path $verFile -Encoding UTF8

    # 4. packages (only does work when requirements.txt changed)
    $vpy = Join-Path $InstallDir "venv\Scripts\python.exe"
    & $vpy -m pip install -r (Join-Path $InstallDir "requirements.txt") --quiet --disable-pip-version-check 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Log "Warning: pip install reported an error (continuing)" }

    # 5. start, and roll back if it doesn't come up
    if (Start-HubAndWait $port) {
        Log "Updated to $($latest.sha.Substring(0,7)) and running."
    } else {
        Log "New version didn't start - restoring the previous version."
        Stop-Hub
        foreach ($item in $CodeItems + "VERSION.json") {
            $b = Join-Path $backup $item
            $to = Join-Path $InstallDir $item
            if (Test-Path $to) { Remove-Item $to -Recurse -Force }
            if (Test-Path $b) { Copy-Item $b $to -Recurse -Force }
        }
        & $vpy -m pip install -r (Join-Path $InstallDir "requirements.txt") --quiet --disable-pip-version-check 2>&1 | Out-Null
        if (Start-HubAndWait $port) { Log "Previous version restored and running. See data\hub.log for why the update failed." }
        else { Log "ERROR: previous version didn't start either - check data\hub.log" }
        exit 1
    }
} catch {
    Log "Update failed: $($_.Exception.Message)"
    # Never leave the hub stopped
    if (-not (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)) {
        Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }
    exit 1
} finally {
    if ($tmp) { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
