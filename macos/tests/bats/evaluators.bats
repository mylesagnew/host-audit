#!/usr/bin/env bats
# Pure evaluators: mocked host state in, "STATUS|message" out.

load helpers

setup() { load_script; }

@test "status_from_thresholds bands and NA on non-numeric input" {
    [ "$(status_from_thresholds 2 3 5)" = PASS ]
    [ "$(status_from_thresholds 3 3 5)" = WARN ]
    [ "$(status_from_thresholds 5 3 5)" = FAIL ]
    [ "$(status_from_thresholds '' 3 5)" = NA ]
    [ "$(status_from_thresholds 4.5 3 5)" = NA ]
}

@test "filevault: on, off, encrypting, decrypting, empty, unknown" {
    [ "$(status_of "$(eval_filevault 'FileVault is On.')")" = PASS ]
    [ "$(status_of "$(eval_filevault 'FileVault is Off.')")" = FAIL ]
    [ "$(status_of "$(eval_filevault $'FileVault is On.\nEncryption in progress: Percent completed = 40')")" = WARN ]
    [ "$(status_of "$(eval_filevault $'FileVault is On.\nDecryption in progress: Percent completed = 10')")" = FAIL ]
    [ "$(status_of "$(eval_filevault '')")" = NA ]
    [ "$(status_of "$(eval_filevault 'something new')")" = WARN ]
}

@test "sip: enabled, custom, disabled, empty" {
    [ "$(status_of "$(eval_sip 'System Integrity Protection status: enabled.')")" = PASS ]
    [ "$(status_of "$(eval_sip 'System Integrity Protection status: enabled (Custom Configuration).')")" = WARN ]
    [ "$(status_of "$(eval_sip 'System Integrity Protection status: disabled.')")" = FAIL ]
    [ "$(status_of "$(eval_sip '')")" = NA ]
}

@test "gatekeeper: enabled, disabled, empty" {
    [ "$(status_of "$(eval_gatekeeper 'assessments enabled')")" = PASS ]
    [ "$(status_of "$(eval_gatekeeper 'assessments disabled')")" = FAIL ]
    [ "$(status_of "$(eval_gatekeeper '')")" = NA ]
}

@test "firewall: states 0, 1, 2 and unreadable" {
    [ "$(status_of "$(eval_firewall 0)")" = FAIL ]
    [ "$(status_of "$(eval_firewall 1)")" = PASS ]
    [ "$(status_of "$(eval_firewall 2)")" = PASS ]
    [ "$(status_of "$(eval_firewall '')")" = NA ]
}

@test "firewall stealth: on, off, unreadable" {
    [ "$(status_of "$(eval_firewall_stealth 'Firewall stealth mode is on')")" = PASS ]
    [ "$(status_of "$(eval_firewall_stealth 'Firewall stealth mode is off')")" = WARN ]
    [ "$(status_of "$(eval_firewall_stealth '')")" = NA ]
}

@test "auto-updates: macOS defaults leave macOS updates manual (WARN)" {
    [ "$(status_of "$(eval_auto_updates '' '' '' '' '')")" = WARN ]
}

@test "auto-updates: everything on is PASS" {
    [ "$(status_of "$(eval_auto_updates 1 1 1 1 1)")" = PASS ]
}

@test "auto-updates: checks off or security responses off is FAIL" {
    [ "$(status_of "$(eval_auto_updates 0 1 1 1 1)")" = FAIL ]
    [ "$(status_of "$(eval_auto_updates 1 1 0 1 1)")" = FAIL ]
    [ "$(status_of "$(eval_auto_updates 1 1 1 0 1)")" = FAIL ]
}

@test "auto-updates: downloads off is WARN" {
    [ "$(status_of "$(eval_auto_updates 1 0 1 1 1)")" = WARN ]
}

@test "is_security_update classifies update names" {
    is_security_update "macOS Tahoe 27.2.2"
    is_security_update "Background Security Improvement (a)"
    is_security_update "Safari 27.1"
    is_security_update "XProtectPlistConfigData"
    ! is_security_update "Command Line Tools for Xcode"
}

@test "system-updates: pending security update is FAIL even when the cache is stale" {
    [ "$(status_of "$(eval_system_updates 1 0 30 1)")" = FAIL ]
}

@test "system-updates: never checked is WARN, never PASS" {
    [ "$(status_of "$(eval_system_updates 0 0 '' 0)")" = WARN ]
}

@test "system-updates: non-security pending, reported-only and stale are WARN" {
    [ "$(status_of "$(eval_system_updates 0 2 1 2)")" = WARN ]
    [ "$(status_of "$(eval_system_updates 0 0 1 1)")" = WARN ]
    [ "$(status_of "$(eval_system_updates 0 0 8 0)")" = WARN ]
}

@test "system-updates: fresh empty cache is PASS" {
    [ "$(status_of "$(eval_system_updates 0 0 1 0)")" = PASS ]
}

@test "os-version: below minimum FAIL, at minimum PASS, unreadable NA" {
    [ "$(status_of "$(eval_os_version 14 15)")" = FAIL ]
    [ "$(status_of "$(eval_os_version 15 15)")" = PASS ]
    [ "$(status_of "$(eval_os_version '' 15)")" = NA ]
}

@test "ssh root login: no PASS, keys-only WARN, yes FAIL" {
    [ "$(status_of "$(eval_ssh_root_login no)")" = PASS ]
    [ "$(status_of "$(eval_ssh_root_login prohibit-password)")" = WARN ]
    [ "$(status_of "$(eval_ssh_root_login yes)")" = FAIL ]
}

@test "ssh password: PAM keyboard-interactive counts as password auth" {
    [ "$(status_of "$(eval_ssh_password yes no no)")" = FAIL ]
    [ "$(status_of "$(eval_ssh_password no yes yes)")" = FAIL ]
    [ "$(status_of "$(eval_ssh_password no yes no)")" = PASS ]
    [ "$(status_of "$(eval_ssh_password no no yes)")" = PASS ]
}

@test "downgrade_unverified turns PASS into WARN and keeps FAIL" {
    run downgrade_unverified "PASS|ok"
    [[ "$output" == "WARN|ok [unverified"* ]]
    run downgrade_unverified "FAIL|bad"
    [[ "$output" == "FAIL|bad [unverified"* ]]
}

@test "guest account and automatic login" {
    [ "$(status_of "$(eval_guest 1)")" = FAIL ]
    [ "$(status_of "$(eval_guest 0)")" = PASS ]
    [ "$(status_of "$(eval_guest '')")" = PASS ]
    [ "$(status_of "$(eval_auto_login alice false)")" = FAIL ]
    [ "$(status_of "$(eval_auto_login '' true)")" = FAIL ]
    [ "$(status_of "$(eval_auto_login '' false)")" = PASS ]
}

@test "screen lock: immediate, off, short, 300s, long, unreadable" {
    p='2026-12-05 12:37:29.001 sysadminctl[8015:25108149] '
    [ "$(status_of "$(eval_screen_lock "${p}screenLock is immediate")")" = PASS ]
    [ "$(status_of "$(eval_screen_lock "${p}screenLock is off")")" = FAIL ]
    [ "$(status_of "$(eval_screen_lock "${p}screenLock delay is 5 seconds")")" = PASS ]
    [ "$(status_of "$(eval_screen_lock "${p}screenLock delay is 300 seconds")")" = WARN ]
    [ "$(status_of "$(eval_screen_lock "${p}screenLock delay is 3600 seconds")")" = FAIL ]
    [ "$(status_of "$(eval_screen_lock 'No user session')")" = NA ]
}

@test "password_min_length reads the largest length rule from pwpolicy XML" {
    xml="<string>policyAttributePassword matches '.{4,}+'</string>
<string>policyAttributePassword matches '.{14,}+'</string>"
    [ "$(printf '%s\n' "$xml" | password_min_length)" = 14 ]
    [ -z "$(printf '<plist/>\n' | password_min_length)" ]
}

@test "password policy: none WARN, short FAIL, 12+ PASS" {
    [ "$(status_of "$(eval_password_policy '')")" = WARN ]
    [ "$(status_of "$(eval_password_policy 4)")" = FAIL ]
    [ "$(status_of "$(eval_password_policy 12)")" = PASS ]
}

@test "mdm enrollment" {
    [ "$(status_of "$(eval_mdm $'Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)')")" = PASS ]
    [ "$(status_of "$(eval_mdm $'Enrolled via DEP: No\nMDM enrollment: No')")" = WARN ]
    [ "$(status_of "$(eval_mdm '')")" = NA ]
}

@test "launchd: unsigned FAIL, adhoc/missing WARN, unverified WARN, clean PASS" {
    [ "$(status_of "$(eval_launchd 5 1 0 0 0 ' x(unsigned)')")" = FAIL ]
    [ "$(status_of "$(eval_launchd 5 0 1 0 0 ' x(adhoc)')")" = WARN ]
    [ "$(status_of "$(eval_launchd 5 0 0 1 0 ' x(missing)')")" = WARN ]
    [ "$(status_of "$(eval_launchd 5 0 0 0 2 ' x(unreadable)')")" = WARN ]
    [ "$(status_of "$(eval_launchd 5 0 0 0 0 '')")" = PASS ]
    [ "$(status_of "$(eval_launchd 0 0 0 0 0 '')")" = PASS ]
}

@test "sudo NOPASSWD" {
    [ "$(status_of "$(eval_sudo_nopasswd 2 ' /etc/sudoers.d/ci')")" = WARN ]
    [ "$(status_of "$(eval_sudo_nopasswd 0 '')")" = PASS ]
}

@test "run_as_label names the sudo user once" {
    [ "$(run_as_label alice '')" = alice ]
    [ "$(run_as_label root '')" = root ]
    [ "$(run_as_label root alice)" = "root (via sudo from alice)" ]
}
