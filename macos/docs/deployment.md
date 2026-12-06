# Deployment

How to install mac-audit on a fleet of Macs and run it on a schedule.
Everything here is an example: review it before you run it.

## 1. Install a verified release

```bash
v=macos-v0.1.1
base="https://github.com/mylesagnew/host-audit/releases/download/$v"
curl -fsSLO "$base/mac-audit.sh"
curl -fsSLO "$base/SHA256SUMS"
shasum -a 256 -c SHA256SUMS            # must print: mac-audit.sh: OK

# Optional, with the GitHub CLI: verify the signed provenance.
#   gh attestation verify mac-audit.sh --repo mylesagnew/host-audit

sudo mkdir -p /usr/local/libexec/mac-audit
sudo install -o root -g wheel -m 0755 mac-audit.sh /usr/local/libexec/mac-audit/
```

`/usr/local/libexec` owned by root is what you want for a script that runs
with `sudo`. Through MDM, ship the same file as a package or a script payload.

## 2. Choose a policy

Copy the role closest to the Mac from [`config/roles/`](../config/roles) to
`/usr/local/etc/mac-audit.conf`, or start from
[`config/mac-audit.example.conf`](../config/mac-audit.example.conf). When the
audit runs as root, the policy file must be owned by root and not
world-writable:

```bash
sudo install -o root -g wheel -m 0644 config/roles/shared.conf /usr/local/etc/mac-audit.conf
```

## 3. Schedule it with launchd

[`examples/launchd/`](../examples/launchd) has:

- `run-mac-audit.sh`: runs the audit twice (text report and JSON), writes both
  to `/var/root/mac-audit/reports` (mode 0700) with a timestamp, keeps the
  last 90 runs and exits with the audit's exit code.
- `com.example.mac-audit.plist`: a LaunchDaemon that runs the wrapper as root
  daily at 03:15.

```bash
sudo install -o root -g wheel -m 0755 examples/launchd/run-mac-audit.sh /usr/local/libexec/mac-audit/
sudo install -o root -g wheel -m 0644 examples/launchd/com.example.mac-audit.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.example.mac-audit.plist
sudo launchctl kickstart system/com.example.mac-audit      # first run now
```

A LaunchDaemon has no console user, so `screen-lock` is `NA` in scheduled
runs. Run `sudo mac-audit.sh` from the user's session (or collect that setting
through MDM) if you need it.

## 4. Drift against a known-good baseline

After hardening a Mac, capture its baseline and compare every later run:

```bash
sudo /usr/local/libexec/mac-audit/mac-audit.sh --json --no-report > /var/root/mac-audit/baseline.json
sudo /usr/local/libexec/mac-audit/mac-audit.sh --json --no-report \
    --baseline /var/root/mac-audit/baseline.json --fail-on-drift
```

## 5. Run it remotely

The audit reads local state and must run on the Mac it audits:

```bash
scp mac-audit.sh admin@mac01.example.internal:/tmp/
ssh -t admin@mac01.example.internal 'sudo /bin/bash /tmp/mac-audit.sh --json --no-report' > mac01.json
```

Most MDMs (Jamf, Kandji, Intune, Mosyle) can run it as a script and collect
stdout; use `--json --no-report` there.

## Collecting results

- **SIEM:** ship the `audit-*.json` files, or run with `--jsonl` for one event
  per check.
- **GitHub code scanning:** `--sarif` output can be uploaded with
  `github/codeql-action/upload-sarif`.
- **Clients:** `--html` is a self-contained page with no external assets.

Reports contain reconnaissance-grade data (ports, admin account names, launch
item names). Keep them in an admin-only location and treat them as
confidential.
