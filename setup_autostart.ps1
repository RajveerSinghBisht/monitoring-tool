param(
    [string]$TaskName = "Win11LocalMonitor",
    [switch]$StartNow
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonwPath = Join-Path $ScriptDir "venv\Scripts\pythonw.exe"
$DaemonPath = Join-Path $ScriptDir "daemon.py"

if (-not (Test-Path $PythonwPath)) {
    throw "Virtual environment pythonw.exe not found at '$PythonwPath'. Create venv and install requirements.txt first."
}

if (-not (Test-Path $DaemonPath)) {
    throw "daemon.py not found at '$DaemonPath'."
}

$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

$Action = New-ScheduledTaskAction `
    -Execute $PythonwPath `
    -Argument "`"$DaemonPath`"" `
    -WorkingDirectory $ScriptDir

$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser

$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

$Principal = New-ScheduledTaskPrincipal `
    -UserId $CurrentUser `
    -LogonType Interactive `
    -RunLevel Limited

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Principal $Principal `
    -Description "Local Windows 11 storage and Away Mode monitor (http://127.0.0.1:8742)" `
    -Force | Out-Null

Write-Host "Registered Task Scheduler task '$TaskName' for user '$CurrentUser'."
Write-Host "Executable: $PythonwPath `"$DaemonPath`""
Write-Host "Note: This task is visible in Task Scheduler and Task Manager."

if ($StartNow) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Started scheduled task '$TaskName'."
}
