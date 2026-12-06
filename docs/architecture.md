# Architecture

host-audit is three auditors that share one contract. This page explains what
is shared, what is deliberately not, and how a check is built on each platform.

## Why three scripts, not one program

Each auditor is a **single file in the shell that ships with its OS**:

| Platform | File | Runtime | Why |
|----------|------|---------|-----|
| Linux | `linux/scripts/vps-audit.sh` | Bash 4+ | Present on every server distribution; no interpreter to install as root. |
| Windows Server | `windows/scripts/winserver-audit.ps1` | Windows PowerShell 5.1 and PowerShell 7 | 5.1 ships with every Windows Server; registry, CIM and cmdlets give locale-independent data. |
| macOS | `macos/scripts/mac-audit.sh` | Bash 3.2 (`/bin/bash`) | The only Bash a stock Mac has. |

One file means one download, one checksum, one attestation and one thing to
read before running it as root. A shared runtime (Python, Go) would add a
dependency or a binary that is harder to review, which is why the platforms
share a *contract* instead of code.

## The shared contract

Everything below is identical on all three platforms and is what dashboards,
SIEM parsers and CI gates rely on. It is specified in
[`output-contract.md`](output-contract.md) and enforced in CI by
[`shared/tools/validate-output.py`](../shared/tools/validate-output.py)
against [`shared/schema/host-audit.schema.json`](../shared/schema/host-audit.schema.json).

- **Result shape:** `id`, `test`, `status` (`PASS`/`WARN`/`FAIL`/`NA`),
  `severity`, `message`, `remediation`, `cis`, `evidence`, `ignored`.
- **Document shape:** `tool` (`name`, `version`, `commit`), `timestamp`,
  `hostname`, `summary`, `exit_code`, `results`, and `drift` with `--baseline`.
- **CLI:** the same long options (`--json`, `--strict`, `--ignore`, ...); the
  Windows auditor also keeps PowerShell-style names (`-Json`).
- **Exit codes:** `0` clean, `1` findings, `2` usage/configuration error.
- **Policy files:** `KEY=INTEGER` lines, `*_WARN <= *_FAIL`, parsed never
  executed, refused when writable by unprivileged users.
- **Formats:** text (default), JSON, JSONL, SARIF 2.1.0, Markdown, HTML.

Check **ids are per platform** (`ssh-root-login` exists on Linux and macOS;
`rdp-nla` only on Windows). Where the same control exists on more than one
platform it uses the same id, so a cross-platform dashboard can group it.

## How a check is built

Every auditor separates *gathering* host state from *deciding* a verdict:

```text
gather (side-effect-free reads)  ->  pure evaluator  ->  add result (sanitised)
  sshd -T, ufw status, registry       eval_* / Get-Verdict*     check_security / Add-Result
```

| Step | Linux | Windows | macOS |
|------|-------|---------|-------|
| Metadata (name, severity, CIS, remediation) | `meta_for`, `cis_for`, `KNOWN_IDS` | `$script:CheckMeta` | `meta_for`, `KNOWN_IDS` |
| Gather | `main()` | `Invoke-Check*` | `run_checks` and probe helpers |
| Decide (pure, unit-tested) | `eval_*` -> `STATUS\|message` | `Get-Verdict*` -> `{Status, Message}` | `eval_*` -> `STATUS\|message` |
| Record (sanitised) | `check_security` | `Add-Result` | `check_security` |
| Tests | Bats, sourcing the script | Pester, dot-sourcing the script | Bats under `/bin/bash` 3.2 |

The scripts are **sourceable**: the entry point is guarded, so tests load the
functions and feed the evaluators mocked host state without running an audit.
Each platform's CI also runs the real audit on real hosts (Ubuntu, Debian and
Rocky Linux containers; Windows Server 2022/2025 runners under 5.1 and 7;
macOS 15/26 runners) and validates the output against the shared schema.

## Releases

Platforms are versioned independently and released from prefixed tags by one
workflow, [`.github/workflows/release.yml`](../.github/workflows/release.yml):

| Tag | Artifact | Version variable | Changelog |
|-----|----------|------------------|-----------|
| `linux-vX.Y.Z` | `vps-audit.sh` | `VPS_AUDIT_VERSION` | `linux/CHANGELOG.md` |
| `windows-vX.Y.Z` | `winserver-audit.ps1` | `$script:WA_VERSION` | `windows/CHANGELOG.md` |
| `macos-vX.Y.Z` | `mac-audit.sh` | `MAC_AUDIT_VERSION` | `macos/CHANGELOG.md` |

The workflow refuses to publish when the tag, the script version and the
changelog disagree, stamps the commit into the artifact (`tool.commit`), and
attests both the script and `SHA256SUMS` with Sigstore build provenance.

## Adding a platform or a check

- A new **check** follows its platform's `CONTRIBUTING` rules: stable id,
  metadata entry, pure evaluator with tests, a row in the platform's
  `docs/checks.md` (a test enforces this), and a changelog entry.
- A new **output field** changes the shared schema, so it must be added to all
  three auditors in the same change, or be optional.
- A new **platform** gets its own folder with the same shape (`scripts/`,
  `config/`, `docs/`, `examples/`, `tests/`, `CHANGELOG.md`, `README.md`),
  path-filtered workflows and a tag prefix in `release.yml`.
