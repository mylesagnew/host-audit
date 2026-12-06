# Wrapper for a scheduled winserver-audit run (see docs/deployment.md).
# Writes a timestamped text report and JSON document to $ReportDir, keeps the
# last $Keep runs, and exits with the audit's exit code.
param(
    [string]$ScriptPath = "$env:ProgramFiles\winserver-audit\winserver-audit.ps1",
    [string]$ReportDir = "$env:ProgramData\winserver-audit\reports",
    [string]$PolicyPath = "$env:ProgramData\winserver-audit\policy.conf",
    [int]$Keep = 90
)
$ErrorActionPreference = 'Stop'
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$exe = Join-Path $PSHOME 'powershell.exe'
if (-not (Test-Path -LiteralPath $exe)) { $exe = (Get-Process -Id $PID).Path }

$common = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath)
$opts = @()
if (Test-Path -LiteralPath $PolicyPath) { $opts += @('-Policy', $PolicyPath) }

# Text report (protected ACL is applied by the audit itself).
& $exe @common @opts -Output (Join-Path $ReportDir "winserver-audit-report-$ts.txt") *> $null
# JSON for dashboards / drift. The child's stdout is the JSON document.
$json = & $exe @common @opts -Json -NoReport 2>$null
$rc = $LASTEXITCODE
$jsonPath = Join-Path $ReportDir "audit-$ts.json"
[IO.File]::WriteAllText($jsonPath, ($json -join "`n"), (New-Object Text.UTF8Encoding $false))

# Retention.
foreach ($pattern in 'winserver-audit-report-*.txt', 'audit-*.json') {
    Get-ChildItem -LiteralPath $ReportDir -Filter $pattern | Sort-Object Name -Descending |
        Select-Object -Skip $Keep | Remove-Item -Force
}
exit $rc
