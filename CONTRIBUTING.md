# Contributing

Thanks for helping. These auditors run as root or Administrator on people's
servers and Macs, so the bar is "small, readable, and obviously correct"
rather than "clever".

## Repository layout

| Folder | What lives there |
|--------|------------------|
| `linux/` | `scripts/vps-audit.sh`, Bats tests, systemd/cron examples, role policies |
| `windows/` | `scripts/winserver-audit.ps1`, Pester tests, scheduled-task examples, role policies |
| `macos/` | `scripts/mac-audit.sh`, Bats tests, launchd example, role policies |
| `shared/` | The JSON schema and the output validator every platform's CI uses |
| `docs/` | Cross-platform docs: architecture, output contract, threat model |

Each platform folder keeps its own `README.md`, `CHANGELOG.md`, `docs/checks.md`,
`docs/deployment.md` and `docs/threat-model.md`.

## Local setup

| Platform | You need | Run |
|----------|----------|-----|
| Linux | Bash 4+, [ShellCheck](https://www.shellcheck.net/), [shfmt](https://github.com/mvdan/sh) v3.10+, [Bats](https://github.com/bats-core/bats-core), `python3`; optional Docker | `make -C linux check`, `make -C linux container` |
| Windows | PowerShell 7 (any OS) or Windows PowerShell 5.1, Pester 5.7.1, PSScriptAnalyzer 1.25.0 | `make windows`, or the commands below |
| macOS | A Mac with Bats, ShellCheck and `python3` (`brew install bats-core shellcheck`) | `make -C macos check` |
| Shared | `python3` with `jsonschema==4.23.0` | `make shared` |

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -SkipPublisherCheck
Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser
cd windows
foreach ($d in 'scripts', 'examples', 'tests') { Invoke-ScriptAnalyzer -Path $d -Recurse -Settings ./PSScriptAnalyzerSettings.psd1 }
Invoke-Pester tests
```

The unit tests run anywhere their shell runs. Full audits run only on their own
OS; CI runs them on Ubuntu/Debian/Rocky containers, Windows Server 2022/2025
(PowerShell 5.1 and 7) and macOS 15/26. Before a release, also run the auditor
once on a real host, privileged and unprivileged.

## Design rules (all platforms)

1. **Decision logic is pure.** Gather host state, then hand it to a pure
   evaluator (`eval_*` in Bash, `Get-Verdict*` in PowerShell) that returns a
   status and message. Evaluators get unit tests by sourcing/dot-sourcing the
   script (the entry point is guarded).
2. **Never a false PASS.** If a value cannot be measured, report `NA` (or
   `WARN` if the operator must act). If the data source is incomplete or
   stale, say so in the message.
3. **Stable ids.** A check's `id` never changes once released. New checks need
   a metadata entry and a row in the platform's `docs/checks.md` (a test
   enforces this). Reuse an existing id when the same control exists on
   another platform (see [`docs/checks.md`](docs/checks.md)).
4. **No new side effects by default.** Network calls and host changes must be
   opt-in flags, log to stderr, and never change stdout or the exit code.
5. **Treat host data as hostile.** Anything read from the system goes through
   the sanitising result helper (`check_security` / `Add-Result`) or the
   matching escape helper.
6. **Fail fast.** Validate arguments before the audit starts and exit `2`.
7. **Keep the contract shared.** The JSON shape is defined once in
   [`shared/schema/host-audit.schema.json`](shared/schema/host-audit.schema.json).
   A new field goes into all three auditors in the same change, or is optional.
   CLI options keep the same name on every platform.

### Platform rules

- **Linux:** format with `shfmt -i 4 -ci -bn`; ShellCheck at style level.
- **macOS:** Bash 3.2 only: no associative arrays, `mapfile`, `${x,,}`,
  namerefs, `&>>` or `|&`; guard empty arrays with `${a[@]+"${a[@]}"}` under
  `set -u`. A test greps for the common offenders.
- **Windows:** Windows PowerShell 5.1 compatible and ASCII-only (no `??`, `?.`,
  ternary, `-AsHashtable` or three-argument `Join-Path`; a test enforces
  ASCII). No localised text parsing: use the registry, CIM, cmdlet objects,
  SIDs and GUIDs, and call native tools by full System32 path. Keep the plain
  `param()` block (no `[CmdletBinding()]`) so unknown arguments exit `2`.

## Pull requests

- One logical change per PR, with an entry under `[Unreleased]` in the
  affected platform's `CHANGELOG.md` (and the root `CHANGELOG.md` for changes
  to `shared/`, `docs/` or CI).
- The platform's lint and tests must pass. CI only runs a platform's workflows
  when its folder or `shared/` changes.
- If you change the JSON shape, update the shared schema and say so in every
  affected changelog (consumers key on it).

## Releasing (maintainer)

Each platform is versioned and released on its own:

1. Bump the version in the script (`VPS_AUDIT_VERSION`, `$script:WA_VERSION`
   or `MAC_AUDIT_VERSION`) and roll `[Unreleased]` into a dated `## [X.Y.Z]`
   section of that platform's `CHANGELOG.md`.
2. Update the version in the root and platform READMEs and `docs/deployment.md`.
3. Tag `linux-vX.Y.Z`, `windows-vX.Y.Z` or `macos-vX.Y.Z` on `main` and push
   the tag. The release workflow refuses to publish if the tag, script version
   and changelog disagree (or, on Windows, if the script has non-ASCII bytes).

## Security issues

Please do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
