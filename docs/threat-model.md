# Threat model

Every host-audit auditor is a privileged script (root on Linux and macOS,
Administrator on Windows) that reads sensitive host state and, on request,
changes it. This page records what the three have in common: the assets, the
adversaries, the shared controls and what is out of scope. Platform-specific
controls, with the function that implements each, are in:

- [Linux](../linux/docs/threat-model.md) (`vps-audit.sh`)
- [Windows Server](../windows/docs/threat-model.md) (`winserver-audit.ps1`)
- [macOS](../macos/docs/threat-model.md) (`mac-audit.sh`)

## Assets

| Asset | Why it matters |
|-------|----------------|
| The host itself | The auditor runs privileged: a bug can become code execution as root/Administrator, or a remediation can lock the operator out (SSH, RDP, a remote Mac session). |
| The verdict | A false `PASS` is worse than no audit: it creates false assurance in reports and CI gates. |
| The report | Hostname, listening ports, services, administrator account names and (optionally) public IP: reconnaissance-grade data. |
| Webhook secrets | Chat/automation webhook URLs usually embed a bearer token. |

## Trust boundaries and adversaries

| Adversary | Can influence | Assumed **not** able to |
|-----------|---------------|-------------------------|
| Unprivileged local user | Files in directories they can write, names of files, services, launch items and accounts they create, their own processes' command lines | Modify root/Administrator-owned files or the script itself |
| Network observer | Traffic leaving the host | Break TLS |
| Compromised download mirror or CI runner | The script you download | Forge a Sigstore attestation for this repository |
| The operator | Every flag and input file | Nothing: trusted (see "Out of scope") |

## Shared controls

Each platform implements these in its own language; the platform pages say
where.

| Threat | Shared control |
|--------|----------------|
| A planted binary earlier in `PATH` runs privileged | Bash: `PATH`/`IFS` reset before any command. PowerShell: native tools called by full System32 path. |
| Localised or variable tool output silently breaks parsing | Bash: `LC_ALL=C`. PowerShell: registry, CIM, cmdlet objects and SIDs; no parsing of localised text. |
| Report read by other users, or written through a link | Created atomically, refuses existing paths and links, readable only by root/Administrators from the first byte. |
| Terminal escape or parser injection via hostile host data | Control characters stripped before output; JSON, HTML and Markdown escaping. |
| Policy file as a code-execution vector | `KEY=INTEGER` lines parsed, never sourced or dot-sourced; unknown keys rejected. |
| Unprivileged user weakening a privileged audit | Policy and baseline files must be regular files not writable by unprivileged users. |
| A typo silently disabling a CI gate | Unknown flags and check ids exit `2` before anything is audited. |
| False `PASS` from incomplete data | Unmeasurable -> `NA`; unverifiable `PASS` (for example SSH without `sshd -T`) downgraded to `WARN` and tagged unverified. |
| Unrequested network traffic | No network calls by default; `--public-ip` and `--webhook` are opt-in and log only to stderr. |
| Webhook token exposure or over-sharing | `https://` only; environment variable keeps the token off the command line; payload limited to summary plus `WARN`/`FAIL` id, status, severity and message. |
| Remediation locks the operator out or reports false success | Dry run by default; apply needs root/Administrator; `FAIL`ed checks from a short allowlist only; each change verified, and rolled back where possible. |
| Tampered download | `SHA256SUMS` plus Sigstore build-provenance attestation for the script and the checksum file; the release workflow refuses a tag that disagrees with the script version or changelog. |
| Compromised CI dependency | Actions pinned by commit SHA and updated by Dependabot; tool downloads checksum-verified; least-privilege `permissions`; `persist-credentials: false`; releases gated by a protected `release` environment. |

## Out of scope / residual risk

- **The operator is trusted.** Anyone who can run the auditor privileged can
  already do anything. Do **not** let unprivileged users run it privileged with
  arbitrary arguments (a `sudo` rule, a JEA endpoint): `--output` creates
  privileged files at a chosen path and `--remediate-apply` changes system
  configuration, by design.
- **A host that is already compromised** at root/Administrator or kernel level
  can fake every value the auditor reads. These are configuration reviews, not
  rootkit or intrusion detectors.
- **Report confidentiality after creation.** Where you copy the report is up
  to you.
- **Webhook endpoint trust.** The receiving service sees the hostname and
  findings.
- **`--public-ip`** reveals to api.ipify.org that the host ran the tool.
- **Heuristic checks.** Thresholds (service count, open ports, resource usage)
  are judgement calls, tunable with `--policy`.
- **Process command lines are visible** to other local users. Pass secrets
  through the environment, not arguments.
