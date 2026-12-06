# Deployment

The same four steps apply on every platform; the platform guides have the
exact commands, scheduler files and remote-execution recipes.

| Platform | Guide | Scheduler example |
|----------|-------|-------------------|
| Linux | [linux/docs/deployment.md](../linux/docs/deployment.md) | systemd timer, cron (`linux/examples/`) |
| Windows Server | [windows/docs/deployment.md](../windows/docs/deployment.md) | Scheduled task as SYSTEM (`windows/examples/scheduled-task/`) |
| macOS | [macos/docs/deployment.md](../macos/docs/deployment.md) | LaunchDaemon (`macos/examples/launchd/`) |

## 1. Install a verified release

Download the script and `SHA256SUMS` from a tagged release (`linux-v*`,
`windows-v*` or `macos-v*`), verify the checksum, and optionally the signed
build provenance:

```bash
gh attestation verify <script> --repo mylesagnew/host-audit
gh attestation verify SHA256SUMS --repo mylesagnew/host-audit
```

Install it somewhere only root/Administrators can write, for example
`/usr/local/bin` or `C:\Program Files\host-audit`. Never run an unpinned
script from `main` as root.

## 2. Choose a policy

Start from the platform's `config/*.example.conf` or a role profile in
`config/roles/` (Linux and Windows: `web`, `database`, `bastion`; macOS:
`developer`, `shared`, `build-host`). Keep the file root/Administrator-owned:
the auditor refuses one that unprivileged users can write.

## 3. Schedule it

Run daily as root/SYSTEM, writing timestamped text and `--json` reports to a
directory only root/Administrators can read. Exit code `1` means findings, not
a failed job; treat only `2` and above as errors.

## 4. Track drift

Save a `--json` run after hardening as the baseline, then compare later runs:

```bash
sudo vps-audit.sh --json --no-report --baseline /etc/vps-audit/baseline.json --fail-on-drift
```

`--fail-on-drift` exits `1` when any check got worse. Because the JSON schema
is shared, one collector can store and compare baselines for all platforms.
