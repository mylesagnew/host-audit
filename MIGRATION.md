# Migration and status

How `vps-audit`, `winserver-audit` and `mac-audit` became `host-audit`, what
changed for users, and what is left to do. Snapshot as of 2026-12-07.

## What moved where

| Before | After |
|--------|-------|
| `mylesagnew/vps-audit` (66 commits, tags `v2.0.0`-`v4.1.0`) | `linux/`; tags kept as `linux-v2.0.0`-`linux-v4.1.0` |
| `mylesagnew/winserver-audit` (8 commits) | `windows/` |
| `mylesagnew/mac-audit` (3 commits) | `macos/` |
| Three identical-shape schemas (`docs/*-audit.schema.json`) | `shared/schema/host-audit.schema.json` |
| Three inline schema checks in CI | `shared/tools/validate-output.py` |
| 3 x LICENSE, SECURITY, CONTRIBUTING, editorconfig, gitignore, dependabot | One of each at the root (both copyright notices kept in LICENSE) |
| 3 x release workflow | `.github/workflows/release.yml`, tag prefixes `linux-v`, `windows-v`, `macos-v` |
| 3 x actionlint job | `.github/workflows/repo-lint.yml` |
| vps-audit's threat model | `docs/threat-model.md` (shared) + `linux/docs/threat-model.md` (Linux controls) |

History was preserved by rewriting each repository into its subfolder
(`git filter-branch --index-filter`) and merging the three with
`--allow-unrelated-histories`. `git log -- linux/scripts/vps-audit.sh` goes
back to vps-audit's first commit; commit hashes differ from the originals.

## What changed for users

- **Nothing in the check contract.** Script names, check ids, flags,
  environment variables, JSON shape, exit codes and policy formats are the
  same. Verified for Linux by running the original and the merged script side
  by side (see below).
- **Links.** Report headers, `--help`, and SARIF `informationUri`/`helpUri`
  point at `https://github.com/mylesagnew/host-audit`.
- **Windows gains GNU-style options** (`--json`, `--no-report`, `-o FILE`,
  `--ignore a,b`, ...), so one runbook covers all three platforms. The
  `-Json` style is unchanged.
- **Releases and downloads** move to `host-audit` with prefixed tags. Old
  vps-audit releases stay where they are.

## Verification done

| Area | Result |
|------|--------|
| Linux, unprivileged, WSL Ubuntu 22.04 | Original v4.1.0 and merged script: identical check ids and order, identical results (CPU/memory excluded) except `unattended-upgrades`, which v4.1.0 wrongly reported as `WARN` because of the `pipefail` race fixed here (the merged script reports `PASS`, matching the host config), same exit code, identical `--list-checks`; `--help` differs only in the schema path, the text report only in the repository URL. Usage errors exit `2`. |
| Windows, Windows 11 / PowerShell 5.1 | Pester: 173 tests pass (155 existing + 18 new for long options). Live audit with `-File` and from a PowerShell prompt using GNU-style options. Script is ASCII-only. |
| macOS | `bash -n` only (no Mac available). |
| Workflows | All YAML parses; every action pinned by commit SHA; all relative Markdown links resolve. |

## Not verified yet

- **Linux as root and the Bats suite.** Planned in an Ubuntu container, but
  Docker Desktop's engine did not start on the build machine. Run
  `make -C linux container` (or let CI run it).
- **ShellCheck, shfmt, PSScriptAnalyzer and actionlint** were not available
  locally; CI runs all of them.
- **macOS Bats and the real audit** need a Mac or the `macos-integration`
  workflow.
- **The shared validator** compiles in CI's `repo-lint` job; its first real
  run is in each platform's CI.

## Still to do

### Publishing

Done on 2026-12-07:

- `mylesagnew/host-audit` created and made public (build-provenance
  attestations are not available on user-owned private repositories).
- CI green on all three platforms. The first run surfaced a real `pipefail`
  false-negative in vps-audit 4.1.0 (ShellCheck SC2337), now fixed.
- Released `linux-v4.1.1`, `windows-v0.2.0` and `macos-v0.1.1`; each
  checksum and Sigstore attestation verified after download.
- vps-audit, winserver-audit and mac-audit archived (not deleted), each with
  a "moved to host-audit" notice in its README. vps-audit's v4.1.0 release
  still downloads, matches its checksum and verifies its attestation.

Still open:

1. Protect the `release` environment (required reviewers, tag rule `*-v*`).
   The release workflow created it on first use with no protection rules.
   Also enable private vulnerability reporting (SECURITY.md links to it).

### Windows

- **Third-party EDR on Windows Server.** Security Center antivirus detection
  only exists on client SKUs; servers need vendor-specific detection, or
  document `-Ignore defender` as the answer.
- Consider a **module source layout** (`windows/src/*.ps1`) built into the
  single released `winserver-audit.ps1`. Today's single file is deliberate
  (one download, one attestation); only split it with a build step and a CI
  check that the built file matches.
- Real **Windows Server 2019** coverage: GitHub only offers 2022/2025 runners.
- Not Authenticode-signed; consider signing releases.

### macOS

- **Failed-login counting** is not implemented (`log show` is too slow);
  revisit with a bounded predicate.
- A real-Mac pre-release run on the oldest supported macOS (13).
- Not code-signed or notarised (it is a shell script); verification relies on
  the checksum and attestation.

### Cross-platform

- **Equivalent controls with different ids** (`system-restart` /
  `pending-reboot`, `ssh-password-auth` / `openssh-password-auth`,
  `unattended-upgrades` / `auto-updates`, `local-admins` / `admin-users`) are
  documented in `docs/checks.md`. Renaming would break baselines; if wanted,
  add aliases accepted by `--ignore`/`--fail-on` first.
- `--opt=value` works on Windows but not in the Bash auditors; add it there
  for symmetry.
- Branch protection: required checks combined with path-filtered workflows
  can block PRs that skip a platform. Require only `repo-lint` checks, or add
  an always-running "required" summary job.
- Optionally rename the scripts (`host-audit-linux.sh`, ...) with the old
  names kept as release aliases. Not done, to keep the public interface stable.
