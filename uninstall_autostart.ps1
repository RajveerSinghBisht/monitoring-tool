param(
    [string]$TaskName = "Win11LocalMonitor",
    [switch]$StopProcess
)

$ErrorActionPreference = "Stop"

$Task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $Task) {
    try {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    } catch {
        # Ignore if not currently running
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Unregistered Task Scheduler task '$TaskName'."
} else {
    Write-Host "Task Scheduler task '$TaskName' is not registered."
}

if ($StopProcess) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $Procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -in @("python.exe", "pythonw.exe")) -and
        ($_.CommandLine -like "*$ScriptDir*daemon.py*" -or $_.CommandLine -like "*monitor-tool*daemon.py*")
    }
    foreach ($Proc in $Procs) {
        Stop-Process -Id $Proc.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped monitor process PID $($Proc.ProcessId)."
    }
}
