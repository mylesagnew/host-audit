# Contributing

Thanks for helping. winserver-audit runs elevated on people's servers, so the
bar is "small, readable, and obviously correct" rather than "clever".

## Local setup

You need PowerShell 7 (any OS) with Pester 5 and PSScriptAnalyzer:

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -SkipPublisherCheck
Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser

foreach ($d in 'scripts', 'examples', 'tests') { Invoke-ScriptAnalyzer -Path $d -Recurse -Settings ./PSScriptAnalyzerSettings.psd1 }
Invoke-Pester tests
```

The unit tests run anywhere. The full audit only runs on Windows; CI runs it on
Windows Server 2022 and 2025 under both Windows PowerShell 5.1 and PowerShell 7.
Before a release, also run it once on a real Windows Server VM, elevated and
not elevated.

## Design rules

1. **Decision logic is pure.** Each check gathers host state in an
   `Invoke-Check*` function and hands it to a pure `Get-Verdict*` (or parser)
   function that returns a `Status`/`Message` verdict. Pure functions get Pester
   tests in `tests/` by dot-sourcing the script.
2. **Never a false PASS.** If a value cannot be measured, report `NA` (or `WARN`
   if the operator must act). If the data source is incomplete or stale, say so
   in the message.
3. **Stable ids.** A check's `id` never changes once released. New checks need an
   entry in `$script:CheckMeta` and `docs/checks.md` (a test enforces both).
4. **No new side effects by default.** Network calls and host changes must be
   opt-in flags, log to stderr, and never change stdout or the exit code.
5. **Treat host data as hostile.** Anything read from the system goes through
   `Add-Result` (which sanitises) or the matching `ConvertTo-*Text` helper.
6. **No localised text parsing.** Use the registry, CIM, cmdlet objects, SIDs
   and GUIDs. Call native tools by full System32 path.
7. **Windows PowerShell 5.1 compatible and ASCII-only.** No `??`, `?.`, ternary,
   `-AsHashtable` or three-argument `Join-Path`; no non-ASCII bytes (5.1 reads a
   BOM-less script as ANSI). A test enforces ASCII.
8. **Fail fast.** Validate arguments before the audit starts and exit `2`.

## Pull requests

- One logical change per PR, with a `CHANGELOG.md` entry under `[Unreleased]`.
- PSScriptAnalyzer and Pester must pass; CI also validates the JSON output of a
  real audit against the schema.
- If you change the JSON shape, update `docs/winserver-audit.schema.json`, keep
  it aligned with vps-audit's, and say so in the changelog.

## Releasing (maintainer)

1. Bump `$script:WA_VERSION` in `scripts/winserver-audit.ps1` and roll
   `[Unreleased]` into a dated `## [X.Y.Z]` section in `CHANGELOG.md`.
2. Update the `$v = ` examples in `README.md` and `docs/deployment.md`.
3. Tag `vX.Y.Z` on `main` and push the tag. The release workflow refuses to
   publish if the tag, script version and changelog disagree, or if the script
   contains non-ASCII bytes.

## Security issues

Please do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
