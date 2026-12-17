<#
  iDRAC Hub - Windows installer (Windows Server 2016/2019/2022, Windows 10/11)

  Run in an *elevated* PowerShell from the unzipped idrac-hub folder:
      powershell -ExecutionPolicy Bypass -File .\windows\install.ps1

  What it does
    1. Installs Python 3.12 for all users if a suitable Python isn't already present
    2. Copies the app to C:\iDRACHub (keeps an existing data\ folder - safe for upgrades)
    3. Creates a virtual environment and installs the Python packages
    4. Opens the port in Windows Firewall
    5. Registers a "iDRAC Hub" scheduled task that runs at boot as SYSTEM and restarts on failure
    6. Starts it

  Options: -InstallDir D:\iDRACHub  -Port 9444  -AutoUpdate  -Repo you/your-fork  -Branch main

  Easiest: install / upgrade straight from GitHub with one line (elevated PowerShell):
    irm https://raw.githubusercontent.com/missingo2141/idrac-hub/main/windows/bootstrap.ps1 | iex
  After that, updates are one click in Settings > Updates.
#>
param(
    [string]$InstallDir = "C:\iDRACHub",
    [int]$Port = 9443,
    [string]$Repo = "",
    [string]$Branch = "",
    [switch]$AutoUpdate
)
$ErrorActionPreference = "Stop"
$TaskName = "iDRAC Hub"
$PyVersion = "3.12.10"

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }

# --- admin check
$id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this from an elevated (Run as administrator) PowerShell window."
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Src = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $Src "serve.py"))) { throw "Run this script from inside the unzipped idrac-hub folder." }

# --- 1. Python (must be an all-users install so the SYSTEM account can use it)
function Find-Python {
    $cands = @()
    foreach ($v in "313", "312", "311", "310") {
        $cands += "$env:ProgramFiles\Python$v\python.exe"
    }
    $onPath = Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if ($onPath) { $cands += $onPath }
    foreach ($c in $cands) {
        if ($c -and (Test-Path $c) -and ($c -notmatch "\\Users\\") -and ($c -notmatch "WindowsApps")) {
            $ver = & $c -c "import sys;print('%d.%d' % sys.version_info[:2])" 2>$null
            if ($ver -and [version]$ver -ge [version]"3.10") { return $c }
        }
    }
    return $null
}

Step "Checking for Python 3.10+"
$Py = Find-Python
if (-not $Py) {
    Step "Installing Python $PyVersion (all users)"
    $inst = Join-Path $env:TEMP "python-$PyVersion-amd64.exe"
    Invoke-WebRequest "https://www.python.org/ftp/python/$PyVersion/python-$PyVersion-amd64.exe" -OutFile $inst -UseBasicParsing
    $p = Start-Process $inst -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0 Include_launcher=1" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Python installer failed (exit $($p.ExitCode))" }
    $Py = Find-Python
    if (-not $Py) { throw "Python installed but not found - reboot and run this script again." }
}
Write-Host "    using $Py"

# --- make sure the port isn't used by something else (e.g. War Room's HTTPS on 8443)
$held = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
foreach ($h in $held) {
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($h.OwningProcess)" -ErrorAction SilentlyContinue
    if (-not ($proc -and $proc.CommandLine -like "*$InstallDir*serve.py*")) {
        $what = if ($proc) { "$($proc.Name) (PID $($proc.ProcessId))" } else { "PID $($h.OwningProcess)" }
        throw "Port $Port is already used by $what. Nothing was changed. Pick another port, e.g. -Port 9444"
    }
}

# --- stop an existing install before copying over it
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Step "Stopping existing iDRAC Hub"
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep 2
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
        Where-Object { $_.CommandLine -like "*$InstallDir*serve.py*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

# --- 2. copy files
Step "Copying app to $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
if ((Resolve-Path $Src).Path.TrimEnd('\') -ne (Resolve-Path $InstallDir).Path.TrimEnd('\')) {
    foreach ($item in "app", "static", "vendor", "windows", "serve.py", "requirements.txt", "README.md", "VERSION.json") {
        $from = Join-Path $Src $item
        if (Test-Path $from) {
            $to = Join-Path $InstallDir $item
            if (Test-Path $to) { Remove-Item $to -Recurse -Force }
            Copy-Item $from $to -Recurse -Force
        }
    }
}
$Data = Join-Path $InstallDir "data"
New-Item -ItemType Directory -Force -Path $Data | Out-Null
# Lock the data folder (database, encryption key, TLS key) to Administrators + SYSTEM
& icacls $Data /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null

# --- 3. venv + packages
Step "Creating virtual environment and installing packages (takes a minute)"
$Venv = Join-Path $InstallDir "venv"
if (-not (Test-Path "$Venv\Scripts\python.exe")) { & $Py -m venv $Venv }
$VPy = "$Venv\Scripts\python.exe"
& $VPy -m pip install --upgrade pip --quiet --disable-pip-version-check
& $VPy -m pip install -r (Join-Path $InstallDir "requirements.txt") --quiet --disable-pip-version-check
if ($LASTEXITCODE -ne 0) { throw "pip install failed - check the server can reach pypi.org" }

# --- 4. firewall
Step "Opening TCP $Port in Windows Firewall"
Get-NetFirewallRule -DisplayName $TaskName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $TaskName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain, Private | Out-Null

# --- update settings (keep what's there unless told otherwise)
$updFile = Join-Path $InstallDir "update.json"
$upd = @{ repo = "missingo2141/idrac-hub"; branch = "main"; port = $Port }
if (Test-Path $updFile) {
    try { $old = Get-Content $updFile -Raw | ConvertFrom-Json; if ($old.repo) { $upd.repo = $old.repo }; if ($old.branch) { $upd.branch = $old.branch } } catch {}
}
if ($Repo) { $upd.repo = $Repo }
if ($Branch) { $upd.branch = $Branch }
$upd | ConvertTo-Json | Set-Content -Path $updFile -Encoding UTF8

Step "Registering update tasks (GitHub: $($upd.repo)@$($upd.branch))"
$updArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\windows\update.ps1`""
$sysPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$updSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName "$TaskName-UpdateNow" -Description "iDRAC Hub: update now (started from Settings > Updates)" `
    -Action (New-ScheduledTaskAction -Execute "powershell.exe" -Argument "$updArgs -Force") -Principal $sysPrincipal -Settings $updSettings -Force | Out-Null
$autoWasOn = $false
$existingAuto = Get-ScheduledTask -TaskName "$TaskName-AutoUpdate" -ErrorAction SilentlyContinue
if ($existingAuto) { $autoWasOn = $existingAuto.State -ne "Disabled" }
Register-ScheduledTask -TaskName "$TaskName-AutoUpdate" -Description "iDRAC Hub: nightly update check (toggle in Settings > Updates)" `
    -Action (New-ScheduledTaskAction -Execute "powershell.exe" -Argument $updArgs) -Trigger (New-ScheduledTaskTrigger -Daily -At "4:20am") `
    -Principal $sysPrincipal -Settings $updSettings -Force | Out-Null
if (-not ($AutoUpdate -or $autoWasOn)) { Disable-ScheduledTask -TaskName "$TaskName-AutoUpdate" | Out-Null }

# --- 5. scheduled task (runs at boot, as SYSTEM, restarts if it dies)
Step "Registering startup task '$TaskName'"
$action = New-ScheduledTaskAction -Execute $VPy -Argument "`"$InstallDir\serve.py`" --port $Port --log `"$Data\hub.log`"" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

# --- 6. start + check
Step "Starting"
Start-ScheduledTask -TaskName $TaskName
$ok = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep 2
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) { $ok = $true; break }
}
if (-not $ok) {
    Write-Host "Hub didn't start listening on $Port. Last log lines:" -ForegroundColor Yellow
    if (Test-Path "$Data\hub.log") { Get-Content "$Data\hub.log" -Tail 25 }
    throw "iDRAC Hub didn't start - see the log lines above."
}

$ips = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
    Select-Object -ExpandProperty IPAddress
Write-Host ""
Write-Host "iDRAC Hub is running." -ForegroundColor Green
foreach ($ip in $ips) { Write-Host "  https://$($ip):$Port" }
Write-Host ""
Write-Host "  Self-signed certificate: accept the browser warning the first time."
Write-Host "  Back up $Data (it holds the database AND secret.key that decrypts saved passwords)."
Write-Host "  Logs: $Data\hub.log    Manage: Task Scheduler > '$TaskName'"
Write-Host "  Updates: Settings > Updates in the web UI (from github.com/$($upd.repo))"
