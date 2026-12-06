# Security Policy

## Supported Versions

Only the latest release receives security fixes.

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Reporting a Vulnerability

This tool is often run with sudo, so bugs in it can have real impact
(false assurance, information disclosure in the report file, or unexpected
command execution). Please report suspected vulnerabilities privately.

- **Preferred:** open a [GitHub Security Advisory](https://github.com/mylesagnew/mac-audit/security/advisories/new)
  so the discussion stays private until a fix is released.
- **Alternative:** email the maintainer at `myles.agnew@gmail.com`.

Please include:

- the script version (`mac-audit.sh --version`, or `git rev-parse HEAD`),
- the macOS version and build (`sw_vers`), and whether it ran with sudo,
- a description of the issue and, if possible, steps to reproduce.

Please **do not** open a public issue for security-sensitive reports.

## Disclosure Expectations

- Acknowledgement within **7 days**.
- A fix or mitigation plan within **30 days** where feasible.
- Credit in the changelog for the first reporter, unless you prefer to remain anonymous.

## Scope Notes

- The generated report (`mac-audit-report-*.txt`) contains reconnaissance-grade
  data (hostname, listening ports, administrator account names, launch item
  names, optional public IP). It is created with mode `0600`; keep it protected
  and do not commit it (`.gitignore` already excludes it).
- Do not let non-admin users run this script with `sudo` and arbitrary
  arguments; `--output` and `--remediate-apply` are root operations by design.
- This script is an aid, not a substitute for a professional security audit.

See [docs/threat-model.md](docs/threat-model.md) for the assets, adversaries,
controls and known residual risks. Reports that break one of the listed
controls, or produce a false `PASS`, are in scope.
