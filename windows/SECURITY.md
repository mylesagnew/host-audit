# Security Policy

## Supported Versions

Only the latest release receives security fixes.

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Reporting a Vulnerability

This tool runs with Administrator privileges, so bugs in it can have real impact
(false assurance, information disclosure in the report file, or unexpected
command execution). Please report suspected vulnerabilities privately.

- **Preferred:** open a [GitHub Security Advisory](https://github.com/mylesagnew/winserver-audit/security/advisories/new)
  so the discussion stays private until a fix is released.
- **Alternative:** email the maintainer at `myles.agnew@gmail.com`.

Please include:

- the script version (`winserver-audit.ps1 -Version`, or `git rev-parse HEAD`),
- the Windows Server version and build, and PowerShell edition/version,
- a description of the issue and, if possible, steps to reproduce.

Please **do not** open a public issue for security-sensitive reports.

## Disclosure Expectations

- Acknowledgement within **7 days**.
- A fix or mitigation plan within **30 days** where feasible.
- Credit in the changelog for the first reporter, unless you prefer to remain anonymous.

## Scope Notes

- The generated report (`winserver-audit-report-*.txt`) contains
  reconnaissance-grade data (hostname, listening ports, service names,
  administrator account names, optional public IP). It is created with an ACL
  limited to SYSTEM, Administrators and the user who ran it; keep it protected
  and do not commit it (`.gitignore` already excludes it).
- Do not let non-admin users run this script elevated with arbitrary arguments
  (for example through a JEA endpoint); `-Output` and `-RemediateApply` are
  administrator operations by design.
- This script is an aid, not a substitute for a professional security audit.

See [docs/threat-model.md](docs/threat-model.md) for the assets, adversaries,
controls and known residual risks. Reports that break one of the listed
controls, or produce a false `PASS`, are in scope.
