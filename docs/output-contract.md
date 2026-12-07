# Output contract

The CLI and output rules every host-audit auditor follows. Platform READMEs
document their own checks and extras; anything on this page behaves the same
on Linux, Windows Server and macOS.

## Statuses and exit codes

| Status | Meaning | Affects exit code |
|--------|---------|-------------------|
| `PASS` | Control satisfied | no |
| `WARN` | Review: weak setting, or a value that could not be fully verified | only with `--strict`, or for a `--fail-on` id |
| `FAIL` | Act | yes |
| `NA` | Not applicable to this host, or not measurable | never |

| Exit | Meaning |
|------|---------|
| `0` | No `FAIL` (and no `WARN` under `--strict`) |
| `1` | Findings: any `FAIL`, any `WARN` under `--strict`, a `--fail-on` id that is `WARN`/`FAIL`, or a regression under `--fail-on-drift` |
| `2` | Usage or configuration error. **Nothing was audited.** |

All arguments are validated before the audit starts. Unknown flags, unknown
check ids in `--ignore`/`--fail-on`/`--remediate-only`, an `http://` webhook,
two output formats, an unreadable or untrusted policy/baseline file: all exit
`2`, so a typo can never quietly weaken a CI gate.

## Options

| Option | Linux / macOS | Windows Server (both spellings work) |
|--------|---------------|--------------------------------------|
| JSON / JSONL / SARIF / Markdown / HTML on stdout | `--json` `--jsonl` `--sarif` `--markdown` `--html` | `--json` ... / `-Json` `-Jsonl` `-Sarif` `-Markdown` `-Html` |
| Text report path | `-o FILE`, `--output FILE` | `-o FILE`, `--output FILE`, `--output=FILE` / `-Output FILE` |
| No report file | `--no-report` | `--no-report` / `-NoReport` |
| Exit 1 on WARN | `--strict` | `--strict` / `-Strict` |
| Keep in output, drop from exit code | `--ignore ID[,ID]` | `--ignore ID[,ID]` / `-Ignore` |
| Hard-gate ids | `--fail-on ID[,ID]` | `--fail-on ID[,ID]` / `-FailOn` |
| Drift vs a previous `--json`/`--jsonl` run | `--baseline FILE` | `--baseline FILE` / `-Baseline` |
| Exit 1 on regression | `--fail-on-drift` | `--fail-on-drift` / `-FailOnDrift` |
| Threshold overrides | `--policy FILE` | `--policy FILE` / `-Policy` |
| List ids, severities, remediations | `--list-checks` | `--list-checks` / `-ListChecks` |
| Version / help | `-V`, `--version` / `-h`, `--help` | same / `-Version` / `-Help` |
| Public IP lookup (network) | `--public-ip` | `--public-ip` / `-PublicIp` |
| Webhook summary (network) | `--webhook URL`, `--webhook-on always\|fail` | same / `-Webhook`, `-WebhookOn` |
| Remediation plan / apply | `--remediate`, `--remediate-apply`, `--remediate-only ID` | same / `-Remediate`, `-RemediateApply`, `-RemediateOnly` |

On Windows, use one spelling per command line. A command line that mixes them
in a way the script cannot parse unambiguously (for example `-Output x` followed
by `--strict`, typed at a PowerShell prompt) exits `2` instead of guessing.

| Environment variable | Purpose |
|----------------------|---------|
| `VPS_AUDIT_WEBHOOK_URL` / `WINSERVER_AUDIT_WEBHOOK_URL` / `MAC_AUDIT_WEBHOOK_URL` | Webhook URL without putting the token on the command line |
| `NO_COLOR` | Disable coloured output |

## JSON document

`--json` emits one document (abridged example below) that validates against
[`shared/schema/host-audit.schema.json`](../shared/schema/host-audit.schema.json):

```json
{
  "tool": { "name": "vps-audit", "version": "4.1.1", "commit": "unknown" },
  "timestamp": "20261207_101254",
  "hostname": "web-01",
  "summary": { "pass": 14, "warn": 3, "fail": 1, "not_applicable": 1 },
  "exit_code": 1,
  "results": [
    {
      "id": "ssh-password-auth",
      "test": "SSH Password Authentication",
      "status": "FAIL",
      "severity": "high",
      "message": "Password authentication is enabled",
      "remediation": "Set 'PasswordAuthentication no' ...",
      "cis": ["5.2"],
      "evidence": "PasswordAuthentication=yes",
      "ignored": false
    }
  ]
}
```

- `tool.name` is `vps-audit`, `winserver-audit` or `mac-audit`; `tool.commit`
  is the release commit (`unknown` for a git checkout).
- `severity` is the control's inherent weight (`critical`/`high`/`medium`/
  `low`/`info`), reported whatever the status.
- `cis` references are **indicative** (CIS Distribution Independent Linux,
  Microsoft Windows Server or Apple macOS Benchmark), not a certified mapping.
- `evidence` is the observed value behind the verdict, sanitised.
- With `--baseline`, a `drift` object lists `regressed` and `improved`
  (`{id, from, to}`), `new` and `removed` check ids.

`--jsonl` writes one object per check with `hostname` and `timestamp` inlined
(for SIEM ingestion). `--sarif` writes SARIF 2.1.0 for code-scanning tools.
`--markdown` and `--html` are human reports; the HTML is self-contained.

## Policy files

```ini
# KEY=INTEGER, one per line; comments with #
DISK_WARN=70
DISK_FAIL=90
```

Keys are platform-specific (see each `config/*.example.conf`). Unknown keys,
non-integers and `*_WARN > *_FAIL` are errors (exit `2`). Files are parsed,
never sourced or dot-sourced, and refused when unprivileged users could have
written them.

## Report file

The default text report (`<tool>-report-<timestamp>.txt` in the current
directory) is created atomically, refuses to follow links or overwrite an
existing file, and is readable only by root/Administrators (mode `0600` on
Linux and macOS; a protected ACL on Windows). It contains reconnaissance-grade
data: keep it out of version control (the repository `.gitignore` excludes it).
