# Checks index

Each platform documents its checks in full (data source, severity, indicative
CIS reference, and what makes each status):

- [Linux checks](../linux/docs/checks.md): 19 ids
- [Windows Server checks](../windows/docs/checks.md): 35 ids
- [macOS checks](../macos/docs/checks.md): 25 ids

Run any auditor with `--list-checks` for ids, severities and remediations from
the CLI. Check ids are stable: once released, an id is never renamed.

## The same control on several platforms

Where a control exists on more than one platform it shares an id, so a
cross-platform dashboard can group results by `id`.

| id | Linux | Windows | macOS | Notes |
|----|:-----:|:-------:|:-----:|-------|
| `firewall` | ✓ | ✓ | ✓ | ufw/firewalld/nftables; Defender Firewall profiles; Application Firewall |
| `system-updates` | ✓ | ✓ | ✓ | Pending updates from the local package/update cache, no network |
| `port-security` | ✓ | ✓ | ✓ | Count of non-loopback listening ports, policy thresholds |
| `password-policy` | ✓ | ✓ | ✓ | Minimum length (and complexity where the OS has it) |
| `disk-usage`, `memory-usage`, `cpu-usage` | ✓ | ✓ | ✓ | Policy thresholds |
| `ssh-root-login` | ✓ | | ✓ | Effective `PermitRootLogin` |
| `ssh-password-auth` | ✓ | | ✓ | Effective `PasswordAuthentication` (Windows: `openssh-password-auth`) |
| `failed-logins` | ✓ | ✓ | | Auth log / journal; Security event 4625 (macOS: not checked, see its docs) |
| `running-services` | ✓ | ✓ | | Count of running services |
| `auto-updates` | | ✓ | ✓ | Linux equivalent: `unattended-upgrades` |
| `guest-account` | | ✓ | ✓ | Guest account disabled |

### Equivalent controls with different ids

These predate the merge and keep their ids, because renaming a released id
would break baselines, `--ignore` lists and dashboards. Map them in your
tooling if you aggregate across platforms.

| Control | Linux | Windows | macOS |
|---------|-------|---------|-------|
| Reboot pending after updates | `system-restart` | `pending-reboot` | |
| OpenSSH password logins | `ssh-password-auth` | `openssh-password-auth` | `ssh-password-auth` |
| Automatic security updates | `unattended-upgrades` | `auto-updates` | `auto-updates` |
| Administrator group size | | `local-admins` | `admin-users` |
