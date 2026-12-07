# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-07

First published release. It also contains everything listed under 0.1.0
below, which was never published on its own.

### Added
- GNU-style long options matching the Linux and macOS auditors: `--json`,
  `--no-report`, `--output FILE` / `--output=FILE` / `-o FILE`, `--ignore a,b`,
  `--fail-on`, `--list-checks`, `-h`/`--help` and the rest. They work under
  `powershell -File` and from a PowerShell prompt; the `-Json` style is
  unchanged. A command line that mixes the two styles in a way that cannot be
  parsed unambiguously exits `2` rather than guessing.

### Changed
- Moved into the [host-audit](https://github.com/mylesagnew/host-audit) monorepo
  as `windows/`. Check ids, JSON shape and exit codes are unchanged; help text
  and SARIF links now point at host-audit, and the schema is the shared
  `shared/schema/host-audit.schema.json`. Releases are tagged
  `windows-vX.Y.Z`.
- `defender` also reads third-party antivirus from Windows Security Center
  (`root/SecurityCenter2`, Windows 10/11 only). When Defender is absent, passive
  or off, an enabled third-party AV with current signatures is `PASS` and one
  with out-of-date signatures is `WARN`, instead of a Defender `FAIL`/`WARN`.
  Evidence gains `wsc_av=`. Windows Server behaviour is unchanged.

## [0.1.0] - 2026-12-05

First release: a Windows Server port of
[vps-audit](https://github.com/mylesagnew/vps-audit) 4.1.0's design and output
contract.

### Added
- `scripts/winserver-audit.ps1`: one read-only script for Windows PowerShell 5.1
  and PowerShell 7, with 35 checks across remote access (RDP, OpenSSH, WinRM),
  firewall and exposure, patching, accounts, credential protection (Defender,
  WDigest, LSA), logging (audit policy, script block logging, failed logons) and
  host health.
- Output formats `-Json`, `-Jsonl`, `-Sarif`, `-Markdown`, `-Html`; the JSON has
  the same shape as vps-audit's (`docs/winserver-audit.schema.json`).
- CI gating (`-Strict`, `-Ignore`, `-FailOn`), drift (`-Baseline`,
  `-FailOnDrift`), threshold policies with `web`, `database` and `bastion`
  roles, and exit codes `0`/`1`/`2` matching vps-audit.
- Opt-in `-PublicIp`, `-Webhook` and a four-item remediation allowlist
  (`smb1`, `wdigest`, `guest-account`, `rdp-nla`), dry run by default.
- Report file created with `CreateNew` and a protected ACL at creation.
- Pester suite for the pure evaluators, parsers and serialisers;
  PSScriptAnalyzer; full-audit integration tests on Windows Server 2022 and 2025
  runners under both shells; attested release workflow.
- Scheduled-task example and deployment, checks and threat-model docs.
