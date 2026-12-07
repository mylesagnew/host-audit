# winserver-audit

[![Windows lint](https://github.com/mylesagnew/host-audit/actions/workflows/windows-lint.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/windows-lint.yml)
[![Windows Server integration](https://github.com/mylesagnew/host-audit/actions/workflows/windows-integration.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/windows-integration.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](../LICENSE)

**A single PowerShell script that tells you, in under a minute, whether a
Windows Server VM has the basics right**: RDP, firewall, patching, account
lockout, Defender, SMB, credential protection, audit policy and exposed ports.
You get a result you can file as evidence or gate a pipeline on.

It is the Windows Server auditor of [host-audit](../README.md), next to the
[Linux](../linux/README.md) (vps-audit) and [macOS](../macos/README.md) auditors,
and follows the same rules:

- **Read-only and offline by default.** No network calls, no changes to the
  host, no modules to install. Runs on the Windows PowerShell 5.1 that ships
  with every Windows Server, and on PowerShell 7.
- **Verdicts you can trust.** Checks read *effective* state (GPO-merged firewall
  profiles, policy-over-local registry values, `sshd -T`). Anything the script
  cannot verify is reported as `WARN`/`N/A`, never a false `PASS`.
- **Same output contract as the Linux auditor.** Stable check ids, JSON (same schema
  shape), JSONL, SARIF, Markdown and HTML, per-role policies, drift detection
  and CI-friendly exit codes, so one dashboard can cover Linux and Windows.

## Contents

- [Quick start](#quick-start)
- [What it checks](#what-it-checks)
- [Requirements](#requirements)
- [Usage](#usage)
- [Output and exit codes](#output-and-exit-codes)
- [Operating it at scale](#operating-it-at-scale)
- [Optional integrations](#optional-integrations)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Contributing](#contributing) · [License](#license)

## Quick start

From an **elevated** PowerShell prompt on the server:

```powershell
$v = 'windows-v0.2.0'
$base = "https://github.com/mylesagnew/host-audit/releases/download/$v"
Invoke-WebRequest "$base/winserver-audit.ps1" -OutFile winserver-audit.ps1 -UseBasicParsing
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS -UseBasicParsing
$want = ((Get-Content SHA256SUMS) -match 'winserver-audit.ps1$' -split '\s+')[0]
if ((Get-FileHash winserver-audit.ps1).Hash.ToLower() -ne $want) { throw 'checksum mismatch' }
Unblock-File winserver-audit.ps1

.\winserver-audit.ps1                                   # coloured report + .\winserver-audit-report-<ts>.txt
.\winserver-audit.ps1 -Json -Strict -NoReport > audit.json   # CI gate
```

If the execution policy blocks the script, run it with
`powershell -NoProfile -ExecutionPolicy Bypass -File .\winserver-audit.ps1`
after verifying the checksum. See [`docs/deployment.md`](docs/deployment.md)
for attestation checks, install location and scheduling.

## What it checks

35 checks, each with a stable id:

| Area | Check id(s) | What "good" looks like |
|------|-------------|------------------------|
| Remote access | `rdp-nla`, `rdp-security-layer`, `rdp-port`, `openssh-password-auth`, `winrm-security` | NLA required, TLS security layer, RDP not on the internet, OpenSSH key-only, WinRM encrypted without Basic |
| Firewall and exposure | `firewall`, `port-security`, `smb1`, `smb-signing`, `tls-legacy`, `llmnr` | All profiles on with inbound Block; few public ports; SMBv1 off; signing required; legacy TLS off |
| Patching | `system-updates`, `auto-updates`, `patch-age`, `pending-reboot` | No pending security updates in a fresh scan; automatic or managed updates; patched within ~35 days |
| Accounts | `account-lockout`, `password-policy`, `guest-account`, `builtin-admin`, `local-admins`, `ntlm-level`, `uac` | Lockout 1-10; length >= 12; Guest off; RID 500 disabled or renamed; few admins; NTLMv2 only; UAC on |
| Credential protection | `defender`, `wdigest`, `lsa-protection` | Defender real-time on with fresh signatures (or a confirmed EDR); WDigest off; LSA as PPL |
| Logging | `audit-policy`, `powershell-logging`, `security-log`, `failed-logins` | Logon and account-management auditing; script block logging; few 4625 events |
| Services and health | `unquoted-service-paths`, `print-spooler`, `running-services`, `disk-usage`, `memory-usage`, `cpu-usage` | No unquoted service paths; Spooler off unless a print server; within policy thresholds |

Per-check sources, statuses and indicative CIS sections are in
[`docs/checks.md`](docs/checks.md). `.\winserver-audit.ps1 -ListChecks` prints
ids, severities and remediations.

## Requirements

- **Windows Server 2016 or later** (2019, 2022 and 2025 are the targets; CI
  runs the full audit on 2022 and 2025). Windows 10/11 works but some verdicts
  are server-oriented.
- **Windows PowerShell 5.1** (built in) or **PowerShell 7.2+**.
- **Elevation** for a complete audit. Without it the script still runs, but
  lockout, password and audit policy, the Security log and the OpenSSH check
  degrade to `N/A` or unverified `WARN`, and a warning says so.
- Uses only built-in modules (CIM, NetSecurity, NetTCPIP, SmbShare, Defender)
  and `auditpol.exe`/`secedit.exe` from System32. Missing features produce
  `N/A`, not errors.

## Usage

```powershell
.\winserver-audit.ps1                                          # human-readable, writes a protected report file
.\winserver-audit.ps1 -NoReport                                # console only
.\winserver-audit.ps1 -Output D:\audits\srv01.txt              # report to a specific path
.\winserver-audit.ps1 -Json > audit.json                       # machine-readable
.\winserver-audit.ps1 -Policy .\config\roles\web.conf          # role-specific thresholds
.\winserver-audit.ps1 -Strict -Ignore rdp-port,auto-updates    # gate on WARN, accept two known deviations
```

| Option | Description |
|--------|-------------|
| `-Json` / `-Jsonl` / `-Sarif` / `-Markdown` / `-Html` | Output format on stdout (default: coloured text). |
| `-Output FILE` | Write the text report to `FILE`. Refuses existing paths, links and directories where non-admins can create files. |
| `-NoReport` | Do not write a report file. |
| `-Strict` | Exit `1` on `WARN` as well as `FAIL`. |
| `-Ignore ID[,ID]` | Keep these checks in the output but out of the exit code. |
| `-FailOn ID[,ID]` | Exit `1` if these checks are `WARN` or `FAIL`, even without `-Strict`. |
| `-Baseline FILE` | Compare with a previous `-Json`/`-Jsonl` run and report drift. |
| `-FailOnDrift` | Exit `1` if any check got worse than the baseline (requires `-Baseline`). |
| `-Policy FILE` | Threshold overrides (`KEY=INTEGER`, never executed). See [`config/`](config). |
| `-ListChecks` | Print every check id, severity and remediation. |
| `-PublicIp` | Look up the public IP via `api.ipify.org` (the only built-in network call). |
| `-Webhook URL`, `-WebhookOn always\|fail` | POST a minimal summary to an `https://` endpoint. |
| `-Remediate`, `-RemediateApply`, `-RemediateOnly ID` | Dry-run or apply a small allowlist of fixes. |
| `-Version` / `-Help` | Version / full help. |

Unknown arguments and unknown check ids in `-Ignore`, `-FailOn` or
`-RemediateOnly` are rejected with exit `2`, so a typo cannot quietly switch off
a CI gate. All validation happens before the audit starts. Lists work both as
`-Ignore a,b` and, under `powershell -File`, as `-Ignore "a,b"`.

**GNU-style options.** Every option also works with the spelling the Linux and
macOS auditors use, so one runbook covers all three: `--json`, `--no-report`,
`--strict`, `-o FILE` / `--output FILE` / `--output=FILE`, `--ignore a,b`,
`--fail-on a,b`, `--baseline FILE`, `--list-checks`, `-h`/`--help`. For example
`.\winserver-audit.ps1 --json --strict --no-report > audit.json`. Use one style
per command line.

| Environment variable | Purpose |
|----------------------|---------|
| `WINSERVER_AUDIT_WEBHOOK_URL` | Webhook URL when `-Webhook` is not given; keeps a token off the command line. |
| `NO_COLOR` | Disable coloured output. |

## Output and exit codes

| Code | Meaning |
|------|---------|
| `0` | No `FAIL` (and no `WARN` under `-Strict`). |
| `1` | Findings: any `FAIL`, any `WARN` under `-Strict`, a `-FailOn` id, or drift under `-FailOnDrift`. |
| `2` | Usage or configuration error. Nothing was audited. |

`N/A` never affects the exit code. Every result carries a stable `id`, `status`
(`PASS`/`WARN`/`FAIL`/`NA`), `severity`, `message`, `remediation`, indicative
`cis` sections, an `evidence` string with the observed values, and an `ignored`
flag. The JSON document validates against
[`shared/schema/host-audit.schema.json`](../shared/schema/host-audit.schema.json) (checked
in CI on real Windows Server runners). It is the same schema the Linux and macOS auditors use.

| Format | Use it for |
|--------|------------|
| `-Json` | Automation, dashboards, baselines |
| `-Jsonl` | SIEM / log ingestion (one object per check, host + timestamp inlined) |
| `-Sarif` | GitHub code scanning |
| `-Markdown` | Tickets, PR comments |
| `-Html` | A self-contained page to hand to a client (no external assets) |

## Operating it at scale

**Scheduling.** [`examples/scheduled-task/`](examples/scheduled-task) registers
a daily task running as SYSTEM, writing timestamped text and JSON reports to an
admin-only directory; [`docs/deployment.md`](docs/deployment.md) walks through
it, plus running the audit over PowerShell remoting or Azure Run Command.

**Per-role policies.** [`config/roles/`](config/roles) ships `web` (IIS),
`database` (SQL Server) and `bastion` (RDP jump host) profiles; every key and
default is documented in
[`config/winserver-audit.example.conf`](config/winserver-audit.example.conf).
Policy files are parsed (never executed), must not be writable by
non-administrators, and must keep each `*_WARN <= *_FAIL`.

**Drift detection.**

```powershell
.\winserver-audit.ps1 -Json -NoReport > C:\ProgramData\winserver-audit\baseline.json
.\winserver-audit.ps1 -Json -NoReport -Baseline C:\ProgramData\winserver-audit\baseline.json -FailOnDrift
```

The output gains a `drift` object with `regressed` and `improved`
(`{id, from, to}`), `new` and `removed`.

**Exceptions.** `-Ignore auto-updates` keeps a result in the report (marked
`ignored`) but out of the exit code, for example when an RMM tool owns patching;
`-FailOn firewall` hard-gates one control even without `-Strict`.

## Optional integrations

Both are off unless you ask for them, and log only to stderr.

### Webhook

```powershell
$env:WINSERVER_AUDIT_WEBHOOK_URL = 'https://hooks.example.com/T0K3N'
.\winserver-audit.ps1 -WebhookOn fail
```

- `https://` only. The URL is never printed, including when delivery fails.
- The body is minimal: tool, hostname, summary and the `WARN`/`FAIL` findings
  (`id`, `status`, `severity`, `message`). Evidence, public IP, ports and
  account names are **not** sent.
- Delivery failures go to stderr and never change stdout or the exit code.

### Remediation

> **`-RemediateApply` modifies the system.** `-Remediate` alone is a dry run
> that only prints the plan.

```powershell
.\winserver-audit.ps1 -Remediate                               # plan only
.\winserver-audit.ps1 -RemediateApply -RemediateOnly smb1,wdigest
```

Only `FAIL`ed checks from a short allowlist are touched:

| Check id | Fix | Safeguards |
|----------|-----|-----------|
| `smb1` | `Set-SmbServerConfiguration -EnableSMB1Protocol $false` | Read back after the change. Removing the `FS-SMB1` feature is left to you (needs a reboot). |
| `wdigest` | `UseLogonCredential = 0` | Old value logged, read back, rolled back on mismatch. |
| `guest-account` | Disable the RID 501 account | Found by RID, so a renamed Guest is still handled; read back. |
| `rdp-nla` | `RDP-Tcp\UserAuthentication = 1` | Refuses when NLA is set by Group Policy (change the GPO). Existing sessions stay connected; clients must support NLA. |

The firewall is deliberately **not** auto-remediated: on a remote VM a wrong
firewall change is a lock-out. Remediation does not re-audit; run the audit
again to confirm.

## Security model

winserver-audit runs elevated on machines you care about, so it is written to
be boring and auditable:

- **No surprise side effects.** Read-only, no network, no host changes unless
  you pass `-PublicIp`, `-Webhook`/`WINSERVER_AUDIT_WEBHOOK_URL` or
  `-RemediateApply`.
- **Hardened execution.** `auditpol.exe` and `secedit.exe` are called by full
  System32 path, not via `PATH`. Nothing parses localised text: registry, CIM,
  cmdlet objects and GUID-addressed audit policy only.
- **Protected report.** Created with `CreateNew` and an explicit ACL (SYSTEM,
  Administrators, you) applied at creation, never overwriting anything.
- **Untrusted host data stays data.** Service paths, account names and
  hostnames are stripped of control characters before they reach your terminal,
  JSON, HTML or Markdown.
- **Inputs that steer the verdict are validated.** Policy and baseline files
  must be regular files that non-admins cannot write; check ids are validated;
  policy errors cite line numbers, not file contents.
- **Supply chain.** Releases ship a checksum and a Sigstore build-provenance
  attestation; CI actions are pinned by commit SHA and updated by Dependabot.

The full threat model, including what the tool does **not** defend against, is
in [`docs/threat-model.md`](docs/threat-model.md). Report vulnerabilities
privately via [SECURITY.md](../SECURITY.md).

## Limitations

- A point-in-time configuration review, not an intrusion detector,
  vulnerability scanner, or a substitute for a professional assessment.
- `system-updates` reads the local Windows Update cache (no network call). It
  is only as fresh as the last scan, which is why a stale scan is `WARN`.
- `port-security` counts TCP listeners below 49152; UDP and dynamic-range RPC
  ports are not counted. Firewall rules decide what is really reachable, so read
  it together with `firewall` and your cloud network security group.
- Group Policy can change settings after the audit runs; the audit reports the
  state at that moment.
- On domain controllers, local account checks reflect domain accounts.
- Third-party antivirus is detected only through Windows Security Center
  (`root/SecurityCenter2`), which exists on Windows 10/11 but **not on Windows
  Server**. On a server, a third-party AV/EDR is not detected and `defender`
  reports `WARN` (Defender absent or passive) or `FAIL` (Defender off) so a
  human confirms the replacement. Accept it with `-Ignore defender`.
- Thresholds (services, ports, admins, resources) are heuristics: tune them per
  role with `-Policy`.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](../CONTRIBUTING.md)
for the local toolchain (PSScriptAnalyzer and Pester) and the design rules
every check follows.

## License

[MIT](../LICENSE).
