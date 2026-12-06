# Checks reference

Every check has a stable `id` (used in JSON/JSONL/SARIF, `-Ignore`, `-FailOn`),
an inherent `severity`, and an indicative CIS section reference. `severity` is
the control's risk weight and is reported regardless of the result: combine it
with `status` for triage.

> **CIS references are indicative**: section-level pointers into the CIS
> Microsoft Windows Server Benchmark (1.1 Password Policy, 1.2 Account Lockout,
> 2.3 Security Options, 5 System Services, 9 Windows Firewall, 17 Advanced Audit
> Policy, 18 Administrative Templates, 18.4 MS Security Guide). Sub-section
> numbers move between benchmark versions, so they are deliberately not given.
> Verify against the exact benchmark version and profile you must meet.

Statuses: **PASS** (control satisfied), **WARN** (review), **FAIL** (act),
**NA** (not applicable to this host; never affects the exit code).

Where a value comes from **Group Policy and local configuration**, the policy
value (`HKLM\SOFTWARE\Policies\...`) wins, as it does in Windows.

## Remote access

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `rdp-nla` | high | 18 | `fDenyTSConnections`, `UserAuthentication` (policy, then `WinStations\RDP-Tcp`) | PASS: NLA required / — / FAIL: not required (NA: RDP off) |
| `rdp-security-layer` | medium | 18 | `SecurityLayer` | PASS: 2 (TLS) / WARN: 1 (Negotiate) or unknown / FAIL: 0 (native RDP) |
| `rdp-port` | low | – | `RDP-Tcp\PortNumber` | PASS: non-default / WARN: 3389 |
| `openssh-password-auth` | high | – | Effective `PasswordAuthentication` from `sshd -T` (elevated) | PASS: `no` / — / FAIL: `yes` (NA: OpenSSH Server not installed) ¹ |
| `winrm-security` | high | 18 | WinRM policy, then `WSMan:\localhost\Service` | PASS: encrypted, no Basic / WARN: Basic allowed or unreadable / FAIL: unencrypted allowed (NA: WinRM stopped) |

¹ Without elevation `sshd -T` cannot run and the script reads
`%ProgramData%\ssh\sshd_config` directly, which cannot resolve `Include` or
`Match`. The verdict is tagged `[unverified ...]` and a PASS becomes **WARN**.

## Network exposure

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `firewall` | high | 9 | `Get-NetFirewallProfile -PolicyStore ActiveStore` (effective, GPO-merged) | PASS: all profiles on, inbound Block / — / FAIL: any profile off or inbound Allow |
| `port-security` | high | – | `Get-NetTCPConnection -State Listen`: unique non-loopback TCP ports below 49152 | threshold `PUBLIC_PORTS_*`. Dynamic-range listeners (RPC) are counted in evidence, not in the verdict. UDP is not counted. |
| `smb1` | high | 18.4 | `Get-SmbServerConfiguration` (registry fallback) | PASS: off / — / FAIL: on |
| `smb-signing` | medium | 2.3 | `RequireSecuritySignature` | PASS: required / WARN: not required |
| `tls-legacy` | medium | – | `SCHANNEL\Protocols\<p>\Server\Enabled` | PASS: SSL 2/3 and TLS 1.0/1.1 explicitly off / WARN: TLS 1.0/1.1 on or left at OS default / FAIL: SSL 2.0 or 3.0 explicitly on |
| `llmnr` | low | 18 | `DNSClient\EnableMulticast` policy | PASS: 0 / WARN: not disabled |

## Patching

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `pending-reboot` | low | – | CBS `RebootPending`, WU `RebootRequired` keys | PASS: none / WARN: reboot pending |
| `auto-updates` | medium | 18 | WU policy (`NoAutoUpdate`, `AUOptions`, `UseWUServer`), `wuauserv` start type | PASS: AUOptions 4 / WARN: 2, 3, 5, 7 or not set by policy / FAIL: disabled |
| `system-updates` | high | – | Windows Update agent, **offline** search of the local cache; `LastSearchSuccessDate` | PASS: none pending, scan < 7 days / WARN: non-security pending, or cache stale/never scanned / FAIL: security or critical pending |
| `patch-age` | medium | – | Newest `Get-HotFix` `InstalledOn` | threshold `PATCH_AGE_*` (days) |

`system-updates` never contacts Windows Update. A host that has not scanned
recently cannot PASS: the result is WARN with the cache age.
`auto-updates` is WARN, not FAIL, when nothing is set by policy, because many
servers are patched by WSUS, Azure Update Manager or an RMM tool the script
cannot see. Accept that with `-Ignore auto-updates` once you have confirmed it.

## Accounts and authentication

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `account-lockout` | medium | 1.2 | `secedit /export` `LockoutBadCount` (elevated) | PASS: 1-10 / WARN: > 10 / FAIL: 0 (NA: not elevated) |
| `password-policy` | medium | 1.1 | `MinimumPasswordLength`, `PasswordComplexity` | PASS: >= 12 with complexity / WARN: >= 12 without / FAIL: < 12 |
| `guest-account` | medium | 2.3 | Local account with RID 501 | PASS: disabled / — / FAIL: enabled |
| `builtin-admin` | low | 2.3 | Local account with RID 500 | PASS: disabled or renamed / WARN: enabled as `Administrator` |
| `local-admins` | medium | – | Members of `S-1-5-32-544` (ADSI, so orphaned SIDs do not break it) | threshold `ADMINS_*` |
| `ntlm-level` | medium | 2.3 | `Lsa\LmCompatibilityLevel` | PASS: 5 / WARN: 3-4 or unset (OS default 3) / FAIL: 0-2 |
| `uac` | medium | 2.3 | `EnableLUA`, `ConsentPromptBehaviorAdmin` | PASS: on and prompting / WARN: admins elevate silently / FAIL: UAC off |

Accounts are found by RID, not by name, so a renamed Administrator or Guest is
still found. On a **domain controller** there are no local accounts: these
checks are NA or reflect domain accounts, and the header says so.

## Credential protection and malware defence

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `defender` | high | 18 | `Get-MpComputerStatus`, `root/SecurityCenter2` `AntiVirusProduct` (client SKUs only) | PASS: AV + real-time on, signatures < `AV_SIG_AGE_WARN` days, or Defender not healthy but a third-party AV is on with current signatures per Security Center / WARN: Defender absent or passive (confirm third-party EDR), signatures ageing, third-party AV on with out-of-date signatures / FAIL: AV or real-time off, signatures >= `AV_SIG_AGE_FAIL` (and no enabled third-party AV) |
| `wdigest` | high | 18.4 | `WDigest\UseLogonCredential` | PASS: unset or 0 / — / FAIL: 1 |
| `lsa-protection` | medium | 18.4 | `Lsa\RunAsPPL` | PASS: 1 or 2 / WARN: off |

## Logging and monitoring

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `security-log` | info | – | Can the Security log be read | PASS: readable / WARN: unreadable or empty |
| `failed-logins` | medium | – | Event 4625 in the last 24 h (bounded read) | threshold `FAILED_LOGINS_*` (NA: log unreadable) |
| `audit-policy` | medium | 17 | `auditpol /backup` CSV, matched by subcategory GUID | PASS: all required / WARN: missing Success or Failure somewhere / FAIL: a required subcategory not audited at all |
| `powershell-logging` | medium | 18 | `ScriptBlockLogging\EnableScriptBlockLogging` policy | PASS: 1 / WARN: not enabled |

`audit-policy` requires Success+Failure for Credential Validation, Logon and
User Account Management, and Success for Special Logon, Security Group
Management and Audit Policy Change. Subcategories are addressed by GUID and the
numeric setting column is used, so a non-English Windows gives the same result.
A default Windows Server install is WARN (Credential Validation failures and
User Account Management failures are not audited).

## Services and host health

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `running-services` | low | 5 | Running `Win32_Service` count | threshold `SERVICES_*` |
| `unquoted-service-paths` | high | – | `Win32_Service.PathName` not quoted with a space before `.exe` | PASS: none / — / FAIL: any |
| `print-spooler` | medium | 5 | `Spooler` service | PASS: absent, stopped or disabled / WARN: running |
| `disk-usage` | medium | – | System drive used % | threshold `DISK_*` |
| `memory-usage` | low | – | Physical memory used % | threshold `MEM_*` |
| `cpu-usage` | low | – | `Win32_Processor.LoadPercentage` (average over sockets) | threshold `CPU_*` |

If a threshold value cannot be measured, the check is **NA**, never a false
FAIL or PASS. Thresholds are tunable per role with `-Policy`; see
[`config/`](../config).

List every id with its severity and remediation from the CLI:

```powershell
.\winserver-audit.ps1 -ListChecks
```

## Fields in machine output

The JSON shape is the same as vps-audit's, so the two tools can share
dashboards, SIEM parsers and baseline tooling.

- `id`, `test`, `status`, `severity`, `message`, `remediation`: per check.
- `cis`: array of indicative CIS section references (may be empty).
- `evidence`: the observed values behind the verdict (e.g.
  `fDenyTSConnections=0 UserAuthentication=0`), for audit trails.
- `ignored`: `true` when excluded from the exit code via `-Ignore`.
