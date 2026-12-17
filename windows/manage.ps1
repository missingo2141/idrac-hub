<#
  Day-to-day control of the installed hub.
      .\manage.ps1 status | restart | stop | start | log
#>
param([ValidateSet("status", "restart", "stop", "start", "log")][string]$Command = "status",
      [string]$InstallDir = "C:\iDRACHub")
$TaskName = "iDRAC Hub"
function Kill-Hub {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
        Where-Object { $_.CommandLine -like "*$InstallDir*serve.py*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
switch ($Command) {
    "status"  { Get-ScheduledTask -TaskName $TaskName | Get-ScheduledTaskInfo | Format-List LastRunTime, LastTaskResult, NextRunTime
                (Get-ScheduledTask -TaskName $TaskName).State }
    "stop"    { Kill-Hub; "Stopped" }
    "start"   { Start-ScheduledTask -TaskName $TaskName; "Started" }
    "restart" { Kill-Hub; Start-Sleep 2; Start-ScheduledTask -TaskName $TaskName; "Restarted" }
    "log"     { Get-Content "$InstallDir\data\hub.log" -Tail 50 -Wait }
}
