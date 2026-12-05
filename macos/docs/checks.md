# Checks reference

Every check has a stable `id` (used in JSON/JSONL/SARIF, `--ignore`,
`--fail-on`), an inherent `severity`, and an indicative CIS section reference.
`severity` is the control's risk weight and is reported regardless of the
result: combine it with `status` for triage.

> **CIS references are indicative**: section-level pointers into the CIS Apple
> macOS Benchmark (1 Install Updates, 2.2 Network, 2.3 Sharing, 2.6 Privacy &
> Security, 2.10 Lock Screen, 2.13 Users & Groups, 5.1 File System
> Permissions, 5.2 Password Management, 5.4 sudo). Sub-section numbers move
> between benchmark versions, so they are deliberately not given. Verify
> against the exact benchmark version and profile you must meet.

Statuses: **PASS** (control satisfied), **WARN** (review), **FAIL** (act),
**NA** (not applicable to this host; never affects the exit code).

Where a setting can come from a **configuration profile** (MDM), the managed
value in `/Library/Managed Preferences` wins, as it does in macOS.

Run as a normal user, most checks are complete. `sudo` adds the effective SSH
configuration (`sshd -T`), the sudoers check and launch items whose programs
only root can read. Under `sudo`, the screen-lock check runs as the invoking
user (`SUDO_USER`), because that setting is per user.

## Disk and boot protection

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `filevault` | high | 2.6 | `fdesetup status` | PASS: on / WARN: encryption in progress / FAIL: off or decrypting |
| `sip` | high | 5.1 | `csrutil status` | PASS: enabled / WARN: custom configuration / FAIL: disabled |
| `gatekeeper` | high | 2.6 | `spctl --status` | PASS: assessments enabled / — / FAIL: disabled |

## Network

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `firewall` | high | 2.2 | `socketfilterfw --getglobalstate` | PASS: State 1 (on) or 2 (block all) / — / FAIL: State 0 |
| `firewall-stealth` | low | 2.2 | `socketfilterfw --getstealthmode` | PASS: on / WARN: off |
| `remote-login` | low | 2.3 | A non-loopback TCP listener on port 22 (`netstat -an -p tcp`) | PASS: off / WARN: on |
| `ssh-root-login` | high | – | Effective `PermitRootLogin` | PASS: `no` / WARN: keys only / FAIL: `yes` (NA: Remote Login off) ¹ |
| `ssh-password-auth` | high | – | Effective `PasswordAuthentication`, `KbdInteractiveAuthentication`, `UsePAM` | PASS: both off / — / FAIL: password, or PAM keyboard-interactive, accepted (NA: Remote Login off) ¹ |
| `screen-sharing` | medium | 2.3 | A non-loopback listener on 5900 (Screen Sharing / Remote Management) | PASS: off / WARN: on |
| `file-sharing` | low | 2.3 | A non-loopback listener on 445 (SMB) | PASS: off / WARN: on |
| `port-security` | high | – | Unique non-loopback TCP listening ports below 49152 | threshold `PUBLIC_PORTS_*`. Dynamic-range listeners (rapportd, AirPlay helpers) are counted in evidence, not in the verdict. UDP is not counted. |

¹ Without root, `sshd -T` cannot run and the script reads
`/etc/ssh/sshd_config.d/*` then `/etc/ssh/sshd_config` (first value wins,
stopping at the first `Match`). The verdict is tagged `[unverified ...]` and a
PASS becomes **WARN**. A stock macOS sshd accepts passwords through PAM
keyboard-interactive even with `PasswordAuthentication no`, so both settings
are checked.

## Updates

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `auto-updates` | medium | 1 | `com.apple.SoftwareUpdate`: `AutomaticCheckEnabled`, `AutomaticDownload`, `CriticalUpdateInstall`, `ConfigDataInstall`, `AutomaticallyInstallMacOSUpdates` (absent = macOS default) | PASS: all on / WARN: downloads off, or macOS updates not auto-installed / FAIL: checks off, or security responses / system data files off |
| `system-updates` | high | 1 | **Cached** result of the last background check: `RecommendedUpdates`, `LastRecommendedUpdatesAvailable`, `LastSuccessfulDate` | PASS: none pending, check < 7 days / WARN: non-security pending, count without detail, stale or never checked / FAIL: macOS, Safari or security update pending |
| `os-version` | medium | 1 | `sw_vers -productVersion` | PASS: major >= `MIN_MACOS_MAJOR` / FAIL: older |

`system-updates` never contacts Apple. A Mac that has not checked recently
cannot PASS. When macOS reports a pending update but has not cached its name
(common for declarative or staged updates), the result is WARN and asks you to
run `softwareupdate -l`.

## Accounts and login

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `guest-account` | medium | 2.13 | `com.apple.loginwindow` `GuestEnabled` | PASS: off / — / FAIL: on |
| `auto-login` | high | 2.13 | `autoLoginUser`, `/etc/kcpassword` | PASS: neither / — / FAIL: either present |
| `screen-lock` | medium | 2.10 | `sysadminctl -screenLock status` | PASS: immediately or <= 5 s / WARN: <= 300 s / FAIL: longer or off (NA: root without a console user) |
| `admin-users` | medium | – | `admin` group membership (excluding root) | threshold `ADMINS_*` |
| `password-policy` | medium | 5.2 | Largest `.{N,}` length rule in `pwpolicy -getaccountpolicies` | PASS: >= 12 / WARN: no rule / FAIL: < 12 |
| `mdm-enrollment` | low | – | `profiles status -type enrollment` | PASS: enrolled / WARN: not enrolled |

A stock macOS install has a 4-character minimum password rule, so
`password-policy` is FAIL until a configuration profile (or `pwpolicy`) sets a
longer one. `mdm-enrollment` is WARN on personal Macs: accept that with
`--ignore mdm-enrollment`.

## Software

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `launchd-unsigned` | high | – | Programs of `/Library/LaunchDaemons` and `/Library/LaunchAgents` items, checked with `codesign --verify --strict` | PASS: all validly signed / WARN: ad-hoc signed, missing program, or unverifiable / FAIL: unsigned or invalid signature |
| `sudo-nopasswd` | medium | 5.4 | `NOPASSWD` in `/etc/sudoers` and `/etc/sudoers.d` | PASS: none / WARN: any (NA: not root) |

`launchd-unsigned` checks the first program a launch item runs. If that is an
interpreter (`/bin/sh script.sh`), the interpreter's Apple signature is what
gets checked, not the script. Per-user `~/Library/LaunchAgents` and Apple's
own items under SIP-protected `/System` are out of scope.

## Resources

| id | Severity | CIS | What it reads | PASS / WARN / FAIL |
|----|----------|-----|---------------|--------------------|
| `disk-usage` | medium | – | `df -Pk /System/Volumes/Data` (falls back to `/`) | threshold `DISK_*` |
| `memory-usage` | low | – | `100 - memory_pressure -Q` free percentage | threshold `MEM_*` |
| `cpu-usage` | low | – | Idle % from the second `top -l 2` sample | threshold `CPU_*` |

If a threshold value cannot be measured, the check is **NA**, never a false
FAIL or PASS. Thresholds are tunable per role with `--policy`; see
[`config/`](../config).

## Not checked (and why)

- **Failed logins.** `log show` over 24 hours takes minutes on a busy Mac and
  its predicates change between releases. Use your MDM or EDR for this.
- **XProtect / malware definitions age.** Covered indirectly: `auto-updates`
  FAILs when system data files are not installed automatically.
- **Firmware password / Secure Boot.** Apple silicon enforces these by design;
  there is no reliable non-interactive read on Intel Macs with a T2 chip.

List every id with its severity and remediation from the CLI:

```bash
./mac-audit.sh --list-checks
```

## Fields in machine output

The JSON shape is the same as vps-audit's and winserver-audit's, so the tools
can share dashboards, SIEM parsers and baseline tooling.

- `id`, `test`, `status`, `severity`, `message`, `remediation`: per check.
- `cis`: array of indicative CIS section references (may be empty).
- `evidence`: the observed values behind the verdict (e.g. `State=0`), for
  audit trails.
- `ignored`: `true` when excluded from the exit code via `--ignore`.
