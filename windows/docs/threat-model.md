# Threat model

winserver-audit is a script you run as Administrator. It reads sensitive host
state and, on request, changes it. This document records what it protects
against, what it deliberately does not, and why, so operators and auditors can
judge whether it is safe to run.

## Assets

| Asset | Why it matters |
|-------|----------------|
| The host itself | The script runs elevated; a bug can become admin code execution or an RDP lock-out. |
| The verdict | A false `PASS` is worse than no audit: it creates false assurance in reports and CI gates. |
| The report | Hostname, listening ports, service names, administrator account names and (optionally) public IP: reconnaissance-grade data. |
| Webhook secrets | Chat/automation webhook URLs usually embed a bearer token. |

## Trust boundaries and adversaries

| Adversary | Can influence | Assumed **not** able to |
|-----------|---------------|-------------------------|
| Unprivileged local user | Files in directories they can write, service and account names they create, the command line of their own processes | Modify files owned by Administrators/SYSTEM or the script itself |
| Network observer | Traffic leaving the host | Break TLS |
| Compromised download mirror | The script you download | Forge a Sigstore attestation for this repository |
| The operator | Every flag and input file | — (trusted; see "Out of scope") |

## Controls

| Threat | Control | Where |
|--------|---------|-------|
| A planted `auditpol.exe`/`secedit.exe` earlier in `PATH` runs as admin | Native tools are called by full path from `Environment.SpecialFolder.System`, not `PATH` or `%SystemRoot%` | `Get-System32Path` |
| Localised output silently breaks parsing (wrong verdict) | No parsing of localised text: registry, CIM and cmdlet objects; audit policy by subcategory GUID and the numeric setting column; secedit keys are not localised | `ConvertFrom-AuditPolCsv`, live checks |
| Report readable by other users | Created with `FileMode.CreateNew` and a protected ACL (SYSTEM, Administrators, current user) applied **at creation**, so there is no window with inherited permissions | `Open-ReportFile` |
| Link / clobber attack on the report path | Refuses an existing entry at the path (dangling links included), reparse-point parents and parents where Everyone/Users/Authenticated Users can create files | `Open-ReportFile` |
| Terminal escape injection via hostile service paths, account or host names | C0 and C1 control characters (including ESC and CSI `0x9B`) replaced before any output | `ConvertTo-SafeText` |
| Breaking JSON/HTML/Markdown consumers | Hand-rolled JSON string escaping (identical on 5.1 and 7, ASCII-only output); HTML and Markdown escaping | `ConvertTo-JsonString`, `ConvertTo-HtmlText`, `ConvertTo-MarkdownText` |
| Policy file as a code-execution vector | Parsed as `KEY=INTEGER`, never dot-sourced; unknown keys rejected | `Read-PolicyLine` |
| Non-admin user weakening an elevated audit via policy/baseline | File must be a regular file (no reparse points), <= 1 MiB, not writable by broad groups, and owned by Administrators/SYSTEM/TrustedInstaller/current user when elevated | `Assert-TrustedFile` |
| `-Policy` as a file-read primitive | Errors cite line numbers only, never file contents | `Read-PolicyLine` |
| A typo silently disabling a CI gate | Check ids in `-Ignore`/`-FailOn`/`-RemediateOnly` are validated; unknown arguments rejected with exit 2 | `Find-UnknownId`, `Invoke-WinServerAudit` |
| PowerShell binding errors read as "findings" by CI | The script avoids `[CmdletBinding()]` so unknown arguments reach `$args` and exit 2, not PowerShell's exit 1 | `param` block |
| Stray pipeline output corrupting the exit code | Machine documents are written to `[Console]::Out`, not the pipeline; only a final `0`-`2` value is used as the exit code | `Write-Stdout`, entry point |
| False `PASS` from incomplete data | Unmeasurable values -> `NA`; OpenSSH verdict without `sshd -T` -> tagged unverified, `PASS` downgraded to `WARN`; pending-update count from a stale or never-run scan -> `WARN`; Defender absent -> `WARN` | evaluators |
| Unbounded event-log read stalls the audit | `failed-logins` reads at most `FAILED_LOGINS_FAIL x 10` events | `Invoke-CheckSecurityLog` |
| Webhook token disclosure | `https://` only; prefer `WINSERVER_AUDIT_WEBHOOK_URL` over the command line; the URL is never echoed, including on failure; the body has no evidence, ports or account names | `Test-WebhookUrl`, `Send-Webhook`, `Get-WebhookPayload` |
| Remediation locks you out or silently fails | Allowlist of four fixes, `FAIL` only, dry run by default, apply requires elevation; registry fixes back up the old value, read it back and roll back on mismatch; RDP NLA refuses when set by GPO; firewall is **not** auto-remediated | `Start-Remediation`, `Invoke-RegistryFix` |
| Tampered download | Releases ship `SHA256SUMS` and a Sigstore build-provenance attestation for both files; actions pinned by commit SHA | `release.yml` |

## Known limitations

- **TOCTOU on the report path.** `CreateNew` refuses an existing path, but
  Windows follows a symbolic link created between the check and the open.
  Creating file symlinks needs `SeCreateSymbolicLinkPrivilege` (Administrators
  by default) and the parent-directory check refuses directories where other
  users can create files, so the window needs an attacker who is already
  privileged. Write reports to an admin-only directory (the scheduled-task
  example does).
- **Process command lines are visible** to other users (`Get-CimInstance
  Win32_Process`). Do not pass secrets as arguments; use the environment
  variable for the webhook.
- **The script is not Authenticode-signed.** Verify the checksum and
  attestation, then `Unblock-File`. Running with `-ExecutionPolicy Bypass` is
  only as safe as the file you verified.
- **Temporary policy exports.** `secedit /export` and `auditpol /backup` write
  the security and audit policy (policy values only, no secrets) to uniquely
  named files in the user's temp directory, deleted immediately after parsing.

## Out of scope

- A malicious operator, or anyone who can already modify the script, its
  install directory or the Administrators group.
- Kernel- or hypervisor-level compromise: a rootkit can lie to every API this
  script uses.
- Granting a non-admin user the right to run this script elevated with
  arbitrary arguments (for example via a JEA endpoint): `-Output` and
  `-RemediateApply` are admin-level operations by design.
