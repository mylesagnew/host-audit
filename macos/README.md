# mac-audit

[![macOS lint](https://github.com/mylesagnew/host-audit/actions/workflows/macos-lint.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/macos-lint.yml)
[![macOS integration](https://github.com/mylesagnew/host-audit/actions/workflows/macos-integration.yml/badge.svg)](https://github.com/mylesagnew/host-audit/actions/workflows/macos-integration.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](../LICENSE)

**A single shell script that tells you, in a few seconds, whether a Mac has
the basics right**: FileVault, SIP, Gatekeeper, firewall, updates, sharing
services, login settings, admin accounts and unsigned launch daemons. You get
a result you can file as evidence or gate a pipeline on.

It is the macOS auditor of [host-audit](../README.md), next to the
[Linux](../linux/README.md) (vps-audit) and [Windows Server](../windows/README.md)
(winserver-audit) auditors, and follows the same rules:

- **Read-only and offline by default.** No network calls, no changes to the
  host, nothing to install. Runs on the stock `/bin/bash` 3.2 that ships with
  every Mac.
- **Verdicts you can trust.** Managed (MDM) settings win over local ones, SSH
  is read from `sshd -T` when possible, and update status comes from the local
  cache with its age. Anything the script cannot verify is `WARN` or `N/A`,
  never a false `PASS`.
- **Same output contract as the Linux auditor.** Stable check ids, JSON (same schema
  shape), JSONL, SARIF, Markdown and HTML, per-role policies, drift detection
  and CI-friendly exit codes, so one dashboard can cover Linux, Windows and
  macOS.

## Quick start

```bash
v=macos-v0.1.1
base="https://github.com/mylesagnew/host-audit/releases/download/$v"
curl -fsSLO "$base/mac-audit.sh" && curl -fsSLO "$base/SHA256SUMS"
shasum -a 256 -c SHA256SUMS

bash mac-audit.sh                                  # coloured report + ./mac-audit-report-<ts>.txt
sudo bash mac-audit.sh                             # complete audit (SSH effective config, sudoers)
sudo bash mac-audit.sh --json --strict --no-report > audit.json   # CI gate
```

See [`docs/deployment.md`](docs/deployment.md) for attestation checks, install
location and scheduling with launchd.

## What it checks

25 checks in six groups. Full details, data sources and thresholds are in
[`docs/checks.md`](docs/checks.md).

| Group | Check ids |
|-------|-----------|
| Disk and boot protection | `filevault`, `sip`, `gatekeeper` |
| Network | `firewall`, `firewall-stealth`, `remote-login`, `ssh-root-login`, `ssh-password-auth`, `screen-sharing`, `file-sharing`, `port-security` |
| Updates | `auto-updates`, `system-updates`, `os-version` |
| Accounts and login | `guest-account`, `auto-login`, `screen-lock`, `admin-users`, `password-policy`, `mdm-enrollment` |
| Software | `launchd-unsigned`, `sudo-nopasswd` |
| Resources | `disk-usage`, `memory-usage`, `cpu-usage` |

## Requirements

- macOS 13 or later. CI runs it on GitHub's macOS 15 and 26 runners; it was
  developed on macOS 27. Older releases mostly work, but
  `plutil -extract ... raw` is needed for the launch item check.
- Nothing else: only tools that ship with macOS. `python3` is needed only for
  the test suite.
- Run as your normal user for a quick check; with `sudo` for the complete
  audit. Under `sudo`, `screen-lock` is read for the user who ran `sudo`.

## Usage

```text
mac-audit.sh [--json|--jsonl|--sarif|--markdown|--html] [-o FILE|--no-report]
             [--strict] [--ignore ID,..] [--fail-on ID,..] [--policy FILE]
             [--baseline FILE [--fail-on-drift]] [--list-checks]
             [--public-ip] [--webhook URL [--webhook-on always|fail]]
             [--remediate | --remediate-apply] [--remediate-only ID,..]
```

`bash mac-audit.sh --help` explains every option.

## Output and exit codes

| Exit | Meaning |
|------|---------|
| 0 | No FAIL findings (WARN allowed unless `--strict`) |
| 1 | FAIL findings, or WARN under `--strict` / `--fail-on`, or drift under `--fail-on-drift` |
| 2 | Usage or configuration error; nothing was audited |

`--json` output follows [`shared/schema/host-audit.schema.json`](../shared/schema/host-audit.schema.json),
which the Linux and Windows auditors share. The text report is written with mode
`0600` and the script refuses to overwrite files or follow symlinks.

## Operating it at scale

- **Policies per role**: [`config/roles/`](config/roles) has developer, shared
  and build-host profiles; load one with `--policy`.
- **Accepted risks**: `--ignore mdm-enrollment` keeps a check in the report but
  out of the exit code.
- **Drift**: save a `--json` run after hardening and compare later runs with
  `--baseline FILE --fail-on-drift`.
- **Scheduling**: a LaunchDaemon example is in
  [`examples/launchd/`](examples/launchd).

## Optional integrations

- `--webhook URL` (or `MAC_AUDIT_WEBHOOK_URL`): POSTs a minimal summary of
  WARN/FAIL findings to an `https://` endpoint (Slack, Teams, n8n).
- `--public-ip`: one HTTPS call to api.ipify.org for the report header.
- `--remediate` prints the fix plan for FAILed checks; `--remediate-apply`
  (root) applies the four allowlisted fixes: `firewall`, `gatekeeper`,
  `guest-account` and `auto-login`. Each fix is verified afterwards; settings
  managed by a configuration profile are left alone.

## Security model

The script resets `PATH`, `IFS` and the locale before running anything, never
sources input files, strips control characters from host data, and opens its
report atomically. See [`docs/threat-model.md`](docs/threat-model.md) for the
full list of controls and known limitations.

## Limitations

- An audit aid, not a substitute for a CIS assessment or your MDM's
  compliance reporting. CIS references are indicative.
- Failed-login counting is not included (`log show` is too slow for a quick
  audit); see [`docs/checks.md`](docs/checks.md#not-checked-and-why).
- It reads the state of the Mac it runs on; it does not scan other hosts.

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md). Security issues: see
[SECURITY.md](../SECURITY.md).

## License

[MIT](../LICENSE)
