# host-audit

[![Linux](https://github.com/mylesagnew/host-audit/actions/workflows/linux-lint.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/linux-lint.yml)
[![Linux containers](https://github.com/mylesagnew/host-audit/actions/workflows/linux-container-tests.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/linux-container-tests.yml)
[![Windows Server](https://github.com/mylesagnew/host-audit/actions/workflows/windows-integration.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/windows-integration.yml)
[![macOS](https://github.com/mylesagnew/host-audit/actions/workflows/macos-integration.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/macos-integration.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Read-only security and health audits for a single Linux server, Windows
Server or Mac.** Each auditor is one dependency-free script that tells you, in
under a minute, whether a host has the basics right, and gives you a result you
can file as evidence or gate a pipeline on.

| Platform | Auditor | Language | Checks | Docs |
|----------|---------|----------|--------|------|
| Linux (VPS, cloud VM, bare metal) | `vps-audit.sh` | Bash 4+ | 19 | [linux/](linux/README.md) |
| Windows Server 2016-2025 | `winserver-audit.ps1` | Windows PowerShell 5.1 / PowerShell 7 | 35 | [windows/](windows/README.md) |
| macOS 13+ | `mac-audit.sh` | Bash 3.2 (stock `/bin/bash`) | 25 | [macos/](macos/README.md) |

All three follow the same rules:

- **Read-only and offline by default.** No network calls, no changes to the
  host, nothing to install. Side effects only with an explicit flag
  (`--public-ip`, `--webhook`, `--remediate-apply`).
- **Verdicts you can trust.** Checks read *effective* state (`sshd -T`,
  GPO-merged firewall profiles, MDM-managed settings). Anything that cannot be
  verified is `WARN` or `N/A`, never a false `PASS`.
- **One output contract.** Stable check ids, `PASS`/`WARN`/`FAIL`/`NA`,
  severity, evidence and remediation per result; JSON, JSONL, SARIF, Markdown
  and HTML output; exit codes `0`/`1`/`2`. The JSON of all three validates
  against one schema, [`shared/schema/host-audit.schema.json`](shared/schema/host-audit.schema.json),
  so one dashboard, SIEM parser or baseline store covers every host.
- **Operator controls.** Per-role policies, baseline drift detection,
  `--strict`, `--ignore` and `--fail-on`, and a small, verified remediation
  allowlist.

## Quick start

Always install a **tagged release** and verify it: the auditors run as
root/Administrator. Releases are tagged per platform (`linux-v*`, `windows-v*`,
`macos-v*`); pick the latest from
[Releases](https://github.com/mylesagnew/host-audit/releases). Every release
ships the script, a `SHA256SUMS` file and a Sigstore build-provenance
attestation for both.

### Linux

```bash
tag=linux-v4.1.1
base="https://github.com/mylesagnew/host-audit/releases/download/$tag"
curl -fsSLO "$base/vps-audit.sh" && curl -fsSLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing        # vps-audit.sh: OK
gh attestation verify vps-audit.sh --repo mylesagnew/host-audit   # optional, recommended

sudo bash vps-audit.sh                                           # coloured report + 0600 report file
sudo bash vps-audit.sh --json --strict --no-report > audit.json  # CI gate
```

### Windows Server (elevated PowerShell)

```powershell
$tag = 'windows-v0.2.0'
$base = "https://github.com/mylesagnew/host-audit/releases/download/$tag"
Invoke-WebRequest "$base/winserver-audit.ps1" -OutFile winserver-audit.ps1 -UseBasicParsing
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS -UseBasicParsing
$want = ((Get-Content SHA256SUMS) -match 'winserver-audit.ps1$' -split '\s+')[0]
if ((Get-FileHash winserver-audit.ps1).Hash.ToLower() -ne $want) { throw 'checksum mismatch' }
Unblock-File winserver-audit.ps1

.\winserver-audit.ps1                                    # coloured report + protected report file
.\winserver-audit.ps1 --json --strict --no-report > audit.json   # CI gate (or -Json -Strict -NoReport)
```

### macOS

```bash
tag=macos-v0.1.1
base="https://github.com/mylesagnew/host-audit/releases/download/$tag"
curl -fsSLO "$base/mac-audit.sh" && curl -fsSLO "$base/SHA256SUMS"
shasum -a 256 -c SHA256SUMS

bash mac-audit.sh                                                # quick check as your user
sudo bash mac-audit.sh --json --strict --no-report > audit.json  # complete audit / CI gate
```

## One CLI across platforms

| Option | Linux / macOS | Windows Server |
|--------|---------------|----------------|
| Output format | `--json` `--jsonl` `--sarif` `--markdown` `--html` | same, or `-Json` `-Jsonl` `-Sarif` `-Markdown` `-Html` |
| Report file | `-o FILE` / `--output FILE`, `--no-report` | same, or `-Output FILE`, `-NoReport` |
| CI gating | `--strict`, `--ignore ID,..`, `--fail-on ID,..` | same, or `-Strict`, `-Ignore`, `-FailOn` |
| Drift | `--baseline FILE`, `--fail-on-drift` | same, or `-Baseline`, `-FailOnDrift` |
| Policy | `--policy FILE` (`KEY=INTEGER`, never executed) | same, or `-Policy` |
| Discovery | `--list-checks`, `-V`/`--version`, `-h`/`--help` | same, or `-ListChecks`, `-Version`, `-Help` |
| Opt-in side effects | `--public-ip`, `--webhook URL`, `--remediate`, `--remediate-apply` | same, or `-PublicIp`, `-Webhook`, `-Remediate`, `-RemediateApply` |

| Exit code | Meaning |
|-----------|---------|
| `0` | No `FAIL` (and no `WARN` under `--strict`) |
| `1` | Findings: a `FAIL`, a `WARN` under `--strict`, a `--fail-on` id, or drift under `--fail-on-drift` |
| `2` | Usage or configuration error; nothing was audited |

`NA` never affects the exit code. Unknown flags and unknown check ids are
rejected with exit `2`, so a typo cannot quietly switch off a CI gate. The full
contract is in [`docs/output-contract.md`](docs/output-contract.md).

## How the three relate

The auditors are deliberately **separate scripts, not one cross-platform
binary**. Each is a single file written in the shell that ships with its OS,
so it can be downloaded, checksummed, read in one sitting and run on a fresh
host with nothing installed. What they share is the *contract*: the
check-result shape, the JSON schema, the CLI, the exit codes, the policy file
format and the security design. The Linux auditor (formerly the standalone
`vps-audit` project) is the reference implementation; the Windows and macOS
auditors follow its design. See [`docs/architecture.md`](docs/architecture.md).

## Repository layout

```text
host-audit/
├── linux/      vps-audit.sh, Bats tests, systemd/cron examples, role policies
├── windows/    winserver-audit.ps1, Pester tests, scheduled-task examples, role policies
├── macos/      mac-audit.sh, Bats tests, launchd example, role policies
├── shared/     JSON schema and the output validator every platform's CI uses
├── docs/       architecture, output contract, threat model, deployment, check index
└── .github/    per-platform CI (path-filtered) and one release workflow
```

## Security model

- **No surprise side effects, no telemetry.** Nothing leaves the host unless
  you pass `--public-ip` (one HTTPS request to api.ipify.org) or `--webhook`
  (a minimal `WARN`/`FAIL` summary, `https://` only). Host changes only with
  `--remediate-apply`, from a short allowlist, verified after the change.
- **Hardened execution.** Fixed `PATH`/`IFS`/locale (Bash) or full System32
  paths and no localised-text parsing (PowerShell); reports are created
  atomically and readable only by root/Administrators.
- **Host data is hostile data.** Control characters are stripped before
  anything reaches your terminal, JSON, HTML or Markdown. Policy and baseline
  files are parsed, never executed, and must not be writable by unprivileged
  users.
- **Supply chain.** Releases ship SHA-256 checksums and Sigstore provenance;
  CI actions are pinned by commit SHA and updated by Dependabot.

The shared threat model is in [`docs/threat-model.md`](docs/threat-model.md),
with platform-specific controls in each platform's `docs/threat-model.md`.
Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Limitations

Point-in-time configuration reviews of the host they run on: not intrusion
detectors, vulnerability scanners, or a substitute for a CIS assessment or
professional review. CIS references are indicative. Platform-specific
limitations are listed in each platform's README.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `make help` lists the per-platform
lint and test targets. [MIGRATION.md](MIGRATION.md) records how the three
repositories were merged and what is still open.

## Credits and license

The Linux auditor started as [vernu/vps-audit](https://github.com/vernu/vps-audit)
by Israel Abebe (now [nuver-labs/vps-audit](https://github.com/nuver-labs/vps-audit)).
host-audit is maintained by [@mylesagnew](https://github.com/mylesagnew).
[MIT](LICENSE). Releases of the standalone repositories before the merge
(vps-audit v2.0.0-v4.1.0) remain at
[mylesagnew/vps-audit](https://github.com/mylesagnew/vps-audit/releases); their
tags are kept here with a `linux-` prefix.
