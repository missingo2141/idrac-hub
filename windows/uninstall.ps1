<#
  Removes the iDRAC Hub startup task and firewall rule.
  Keeps C:\iDRACHub\data (your saved servers + key) unless you pass -RemoveEverything.

      powershell -ExecutionPolicy Bypass -File C:\iDRACHub\windows\uninstall.ps1
#>
param([string]$InstallDir = "C:\iDRACHub", [switch]$RemoveEverything)
$TaskName = "iDRAC Hub"
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "$TaskName-UpdateNow" -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "$TaskName-AutoUpdate" -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*$InstallDir*serve.py*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-NetFirewallRule -DisplayName $TaskName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($RemoveEverything) {
    Remove-Item $InstallDir -Recurse -Force
    Write-Host "Removed $InstallDir completely."
} else {
    Write-Host "Stopped and removed the task. Your data is still in $InstallDir\data."
}
