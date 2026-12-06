# Threat model

mac-audit is a script you run as a normal user or with `sudo`. It reads
sensitive host state and, on request, changes it. This document records what
it protects against, what it deliberately does not, and why, so operators and
auditors can judge whether it is safe to run.

## Assets

| Asset | Why it matters |
|-------|----------------|
| The host itself | Under `sudo` a bug can become root code execution, or a firewall change can cut off a remote session. |
| The verdict | A false `PASS` is worse than no audit: it creates false assurance in reports and CI gates. |
| The report | Hostname, listening ports, administrator account names, launch item names and (optionally) public IP: reconnaissance-grade data. |
| Webhook secrets | Chat/automation webhook URLs usually embed a bearer token. |

## Trust boundaries and adversaries

| Adversary | Can influence | Assumed **not** able to |
|-----------|---------------|-------------------------|
| Unprivileged local user | Files in directories they can write, their own processes' command lines, file and account names they create | Modify root-owned files, the script itself or its install directory |
| Network observer | Traffic leaving the host | Break TLS |
| Compromised download mirror | The script you download | Forge a Sigstore attestation for this repository |
| The operator | Every flag and input file | — (trusted; see "Out of scope") |

## Controls

| Threat | Control | Where |
|--------|---------|-------|
| A planted `defaults`/`codesign` earlier in `PATH` runs as root | `PATH` reset to `/usr/sbin:/usr/bin:/sbin:/bin` and `IFS` reset before any command; `socketfilterfw` called by full path | `main` |
| Localised output silently breaks parsing (wrong verdict) | `LC_ALL=C`; plists read with `defaults`/`plutil` rather than scraping UI text | `main`, live probes |
| Report readable by other users | `umask 077` before the file is created, so it is `0600` from the first byte (no chmod-by-name afterwards) | `safe_open_report` |
| Link / clobber attack on the report path | Refuses symlinks, existing files, non-regular files and world-writable parents without the sticky bit; the open itself is `O_CREAT\|O_EXCL` (noclobber), so a swap after the checks fails closed | `safe_open_report` |
| Terminal escape injection via hostile launch item names, update names or host names | Control characters replaced before any output | `sanitize` |
| Breaking JSON/HTML/Markdown consumers | JSON string escaping, HTML and Markdown escaping | `json_escape`, `html_escape`, `md_escape` |
| Policy file as a code-execution vector | Parsed as `KEY=INTEGER`, never sourced; unknown keys rejected; values bounded to 9 digits | `load_policy` |
| Non-root user weakening a root audit via policy/baseline | File must be a regular file (no symlink), not world-writable, and owned by root when running as root | `check_trusted_file` |
| `--policy` as a file-read primitive under a restricted sudo rule | Errors cite line numbers only, never file contents | `load_policy` |
| A typo silently disabling a CI gate | Check ids in `--ignore`/`--fail-on`/`--remediate-only` are validated; unknown arguments exit 2 before the audit | `validate_ids`, `main` |
| False `PASS` from incomplete data | Unmeasurable values -> `NA`; SSH verdict without `sshd -T` -> tagged unverified, `PASS` downgraded to `WARN`; never-checked or stale update cache -> `WARN`; uncached pending update -> `WARN`; unverifiable launch items -> `WARN` | evaluators |
| Network traffic the operator did not ask for | No network calls by default; `system-updates` reads the local cache instead of contacting Apple; `--public-ip` and `--webhook` are opt-in | `main` |
| Webhook token disclosure | `https://` only (also across redirects); prefer `MAC_AUDIT_WEBHOOK_URL`; the URL reaches curl through a config file descriptor, not argv; the body has no evidence, ports or account names | `valid_webhook_url`, `send_webhook`, `webhook_payload` |
| Remediation locks you out or silently fails | Allowlist of four fixes, `FAIL` only, dry run by default, apply requires root; each fix re-reads the setting and reports a mismatch; refuses settings managed by a configuration profile; refuses the firewall when Remote Login is on and built-in signed software is not auto-allowed | `run_remediation`, `remediation_blocker`, `fix_*` |
| Tampered download | Releases ship `SHA256SUMS` and a Sigstore build-provenance attestation for both files; actions pinned by commit SHA | `release.yml` |

## Known limitations

- **Process command lines are visible** to other users (`ps`). Do not pass
  secrets as arguments; use the environment variable for the webhook.
- **The script is not code-signed or notarised.** It is a shell script run by
  `/bin/bash`, so Gatekeeper does not assess it. Verify the checksum and
  attestation before running it with `sudo`.
- **Launch item checks follow the first program only.** An item that runs
  `/bin/sh /path/script.sh` passes on the interpreter's Apple signature; the
  script itself is not inspected.
- **Sharing services are detected by their listening port.** A service moved
  to a non-standard port is still counted by `port-security`, but not by
  `screen-sharing` or `file-sharing`.
- **`sysadminctl` and `profiles` output is not a stable API.** If Apple
  changes the wording, those checks return `NA` (not a false `PASS`) until the
  parser is updated.

## Out of scope

- A malicious operator, or anyone who can already modify the script, its
  install directory or the `admin` group.
- Kernel-level compromise: a rootkit can lie to every tool this script uses.
- Granting a non-admin user the right to run this script with `sudo` and
  arbitrary arguments: `--output` and `--remediate-apply` are root operations
  by design.
