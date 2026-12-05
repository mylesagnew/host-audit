# Deployment

How to install winserver-audit on a fleet of Windows Server VMs and run it on a
schedule. Everything here is an example: review it before you run it.

## 1. Install a verified release

```powershell
$v = 'v0.1.0'
$base = "https://github.com/mylesagnew/winserver-audit/releases/download/$v"
Invoke-WebRequest "$base/winserver-audit.ps1" -OutFile winserver-audit.ps1 -UseBasicParsing
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS -UseBasicParsing

$want = ((Get-Content SHA256SUMS) -match 'winserver-audit.ps1$' -split '\s+')[0]
$have = (Get-FileHash winserver-audit.ps1 -Algorithm SHA256).Hash.ToLower()
if ($have -ne $want) { throw 'checksum mismatch - do not run this file' }

# Optional, from a workstation with the GitHub CLI: verify the signed provenance.
#   gh attestation verify winserver-audit.ps1 --repo mylesagnew/winserver-audit

Unblock-File winserver-audit.ps1
New-Item -ItemType Directory -Force "$env:ProgramFiles\winserver-audit" | Out-Null
Copy-Item winserver-audit.ps1 "$env:ProgramFiles\winserver-audit\"
```

`C:\Program Files` is writable only by Administrators, which is what you want
for a script that runs elevated.

## 2. Choose a policy

Copy the role closest to the server from [`config/roles/`](../config/roles) to
`C:\ProgramData\winserver-audit\policy.conf`, or start from
[`config/winserver-audit.example.conf`](../config/winserver-audit.example.conf).
When the audit runs elevated, the policy file must be owned by Administrators,
SYSTEM or the current user and must not be writable by Users, Everyone or
Authenticated Users (a fresh file under `C:\ProgramData\winserver-audit` that
you created from an elevated prompt meets this).

## 3. Schedule it

[`examples/scheduled-task/`](../examples/scheduled-task) has:

- `Invoke-ScheduledAudit.ps1`: runs the audit twice (text report and JSON),
  writes both to the report directory with a timestamp, keeps the last 90 runs
  and exits with the audit's exit code (so Task Scheduler's "Last Run Result"
  is `0x0` clean, `0x1` findings, `0x2` configuration error).
- `Register-AuditTask.ps1`: creates `C:\ProgramData\winserver-audit\reports`
  readable only by SYSTEM and Administrators, and registers a daily task
  `\Security\winserver-audit` running as SYSTEM.

```powershell
Copy-Item examples\scheduled-task\Invoke-ScheduledAudit.ps1 "$env:ProgramFiles\winserver-audit\"
.\examples\scheduled-task\Register-AuditTask.ps1 -At '03:15'
Start-ScheduledTask -TaskPath '\Security\' -TaskName 'winserver-audit'   # first run now
```

## 4. Drift against a known-good baseline

After hardening a server, capture its baseline and compare every later run:

```powershell
.\winserver-audit.ps1 -Json -NoReport > C:\ProgramData\winserver-audit\baseline.json
.\winserver-audit.ps1 -Json -NoReport -Baseline C:\ProgramData\winserver-audit\baseline.json -FailOnDrift
```

## 5. Run it remotely

Copy the script to the server and run it there; the audit reads local state and
must run on the host it audits:

```powershell
$s = New-PSSession -ComputerName srv01
Copy-Item .\winserver-audit.ps1 -Destination 'C:\Program Files\winserver-audit\' -ToSession $s
Invoke-Command -Session $s { & powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\Program Files\winserver-audit\winserver-audit.ps1' -Json -NoReport }
```

On Azure, `az vm run-command invoke --command-id RunPowerShellScript` runs it
as SYSTEM in the same way.

## Collecting results

- **SIEM:** ship the `audit-*.json` files, or run with `-Jsonl` for one event
  per check.
- **GitHub code scanning:** `-Sarif` output can be uploaded with
  `github/codeql-action/upload-sarif`.
- **Clients:** `-Html` is a self-contained page with no external assets.

Reports contain reconnaissance-grade data (ports, service names, admin
account names). Keep them in an admin-only location and treat them as
confidential.
