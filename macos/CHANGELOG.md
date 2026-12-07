# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-07

First published release. It also contains everything listed under 0.1.0
below, which was never published on its own.

### Changed

- Moved into the [host-audit](https://github.com/mylesagnew/host-audit) monorepo
  as `macos/`. Check ids, flags, JSON shape and exit codes are unchanged; report
  headers, `--help` and SARIF links now point at host-audit, and the schema is
  the shared `shared/schema/host-audit.schema.json`. Releases are tagged
  `macos-vX.Y.Z`.

### Fixed

- Launch-item ad-hoc signature detection, the firewall remediation guard and
  the Gatekeeper remediation check no longer pipe into `grep -q` under
  `pipefail`, which can report a match as a failure when the writer gets
  SIGPIPE (ShellCheck SC2337).

- The "Running as" line no longer prints "root (root)"; under sudo it names
  the invoking user.


## [0.1.0] - 2026-12-05

### Added

- First release: macOS sibling of vps-audit with the same output contract.
- 25 checks: FileVault, SIP, Gatekeeper, application firewall and stealth
  mode, automatic updates, pending updates (from the local cache, no network
  call), macOS version, Remote Login and effective SSH settings, Screen
  Sharing, File Sharing, network-reachable ports, guest account, automatic
  login, screen lock delay, admin accounts, password length policy, MDM
  enrollment, unsigned launch daemons/agents, sudo NOPASSWD rules, disk,
  memory and CPU.
- Text, JSON (schema in `docs/mac-audit.schema.json`), JSONL, SARIF 2.1.0,
  Markdown and HTML output; exit codes 0/1/2.
- `--strict`, `--ignore`, `--fail-on`, `--policy`, `--baseline` /
  `--fail-on-drift`, `--list-checks`, `--webhook`, `--public-ip`.
- Allowlisted remediation (dry run by default, root to apply, verified after):
  firewall, Gatekeeper, guest account, automatic login.
- Runs on the stock macOS `/bin/bash` 3.2.
- Bats test suite, ShellCheck and actionlint CI, full-audit CI on GitHub macOS
  runners with schema validation, signed release workflow.
