#Requires -RunAsAdministrator
# Registers a daily winserver-audit run as SYSTEM (see docs/deployment.md).
# Review before running: this creates a scheduled task and a report directory.
param(
    [string]$InstallDir = "$env:ProgramFiles\winserver-audit",
    [string]$ReportDir = "$env:ProgramData\winserver-audit\reports",
    [string]$At = '03:15'
)
$ErrorActionPreference = 'Stop'

# Report directory readable only by SYSTEM and Administrators (inheritance off).
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $id = New-Object Security.Principal.SecurityIdentifier $sid
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl -LiteralPath $ReportDir -AclObject $acl

$wrapper = Join-Path $InstallDir 'Invoke-ScheduledAudit.ps1'
if (-not (Test-Path -LiteralPath $wrapper)) { throw "copy Invoke-ScheduledAudit.ps1 to $InstallDir first" }

$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ReportDir "{1}"' -f $wrapper, $ReportDir) `
    -WorkingDirectory $ReportDir
$trigger = New-ScheduledTaskTrigger -Daily -At $At
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartWhenAvailable
Register-ScheduledTask -TaskName 'winserver-audit' -TaskPath '\Security\' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Description 'Daily read-only security audit (winserver-audit)' -Force
