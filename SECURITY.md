# Security Policy

## Supported versions

Only the latest release of each auditor receives security fixes.

| Auditor | Supported | Not supported |
|---------|-----------|---------------|
| Linux (`vps-audit.sh`) | 4.x | < 4.0 |
| Windows Server (`winserver-audit.ps1`) | latest 0.x | older 0.x |
| macOS (`mac-audit.sh`) | latest 0.x | older 0.x |

## Reporting a vulnerability

These tools run with root or Administrator privileges, so bugs in them can
have real impact (false assurance, information disclosure in the report file,
or unexpected command execution). Please report suspected vulnerabilities
privately.

- **Preferred:** open a [GitHub Security Advisory](https://github.com/mylesagnew/host-audit/security/advisories/new)
  so the discussion stays private until a fix is released.
- **Alternative:** email the maintainer at `myles.agnew@gmail.com`.

Please include:

- which auditor and its version (`vps-audit.sh --version`,
  `winserver-audit.ps1 --version`, `mac-audit.sh --version`, or
  `git rev-parse HEAD`),
- the OS and version (Linux distribution; Windows Server build and PowerShell
  edition/version; `sw_vers` on macOS) and whether it ran privileged,
- a description of the issue and, if possible, steps to reproduce.

Please **do not** open a public issue for security-sensitive reports.

## Disclosure expectations

- Acknowledgement within **7 days**.
- A fix or mitigation plan within **30 days** where feasible.
- Credit in the changelog for the first reporter, unless you prefer to remain
  anonymous.

## Scope notes

- The generated report (`<tool>-report-*.txt`) contains reconnaissance-grade
  data (hostname, listening ports, services, administrator account names,
  optional public IP). It is created readable only by root/Administrators;
  keep it protected and do not commit it (`.gitignore` already excludes it).
- Do not let unprivileged users run an auditor privileged with arbitrary
  arguments (a `sudo` rule, a JEA endpoint): `--output` and
  `--remediate-apply` are privileged operations by design.
- These scripts are an aid, not a substitute for a professional security
  audit.

See [docs/threat-model.md](docs/threat-model.md) and the platform threat
models for the assets, adversaries, controls and known residual risks. Reports
that break one of the listed controls, or produce a false `PASS`, are in scope.
