# Contributing

Thanks for helping. mac-audit often runs with `sudo` on people's Macs, so the
bar is "small, readable, and obviously correct" rather than "clever".

## Local setup

You need a Mac with [Bats](https://github.com/bats-core/bats-core),
[ShellCheck](https://www.shellcheck.net/) and `python3`:

```bash
brew install bats-core shellcheck
make check            # lint + tests, with the stock /bin/bash 3.2 first in PATH
bash scripts/mac-audit.sh --no-report
sudo bash scripts/mac-audit.sh --no-report
```

Before a release, run the full audit both as a normal user and with `sudo` on
a real Mac, and once on the oldest macOS version you support.

## Design rules

1. **Decision logic is pure.** Each check gathers host state in `run_checks`
   (or a small probe helper) and hands it to a pure `eval_*` function that
   returns `STATUS|message`. Pure functions get Bats tests by sourcing the
   script (`main` is guarded).
2. **Never a false PASS.** If a value cannot be measured, report `NA` (or
   `WARN` if the operator must act). If the data source is incomplete or
   stale, say so in the message.
3. **Stable ids.** A check's `id` never changes once released. New checks need
   an entry in `KNOWN_IDS`, `meta_for` and `docs/checks.md` (a test enforces
   this).
4. **No new side effects by default.** Network calls and host changes must be
   opt-in flags, log to stderr, and never change stdout or the exit code.
5. **Treat host data as hostile.** Anything read from the system goes through
   `check_security` (which sanitises) or the matching escape helper.
6. **Bash 3.2.** No associative arrays, `mapfile`, `${x,,}`, namerefs, `&>>`
   or `|&`; guard empty arrays with `${a[@]+"${a[@]}"}` under `set -u`. A test
   greps for the common offenders and the suite runs under `/bin/bash`.
7. **Fail fast.** Validate arguments before the audit starts and exit `2`.

## Pull requests

- One logical change per PR, with a `CHANGELOG.md` entry under `[Unreleased]`.
- ShellCheck and Bats must pass; CI also validates the JSON output of a real
  audit on GitHub macOS runners against the schema.
- If you change the JSON shape, update `docs/mac-audit.schema.json` and keep it
  compatible with vps-audit's so shared tooling keeps working.
