#!/usr/bin/env bats
# Argument parsing: these paths exit before any host checks run. Run under
# /bin/bash so the stock macOS bash 3.2 is what gets exercised.

setup() {
    SCRIPT="${BATS_TEST_DIRNAME}/../../scripts/mac-audit.sh"
    SH=/bin/bash
    TMP="$(mktemp -d)"
    cd "$TMP" || return 1
}

teardown() { rm -rf "$TMP"; }

@test "--help exits 0 and prints usage" {
    run $SH "$SCRIPT" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage:"* ]]
    [[ "$output" == *"--json"* ]]
    [[ "$output" == *"--remediate-apply"* ]]
}

@test "--version prints the version" {
    run $SH "$SCRIPT" --version
    [ "$status" -eq 0 ]
    [[ "$output" == "mac-audit "* ]]
}

@test "--list-checks lists every id and writes no report" {
    run $SH "$SCRIPT" --list-checks
    [ "$status" -eq 0 ]
    for id in filevault sip gatekeeper firewall launchd-unsigned cpu-usage; do
        [[ "$output" == *"$id"* ]]
    done
    [ -z "$(ls mac-audit-report-* 2>/dev/null)" ]
}

@test "unknown flag exits 2" {
    run $SH "$SCRIPT" --definitely-not-a-flag
    [ "$status" -eq 2 ]
    [[ "$output" == *"unknown option"* ]]
}

@test "missing option argument exits 2" {
    run $SH "$SCRIPT" --ignore
    [ "$status" -eq 2 ]
    run $SH "$SCRIPT" --policy
    [ "$status" -eq 2 ]
}

@test "unknown check id in --ignore / --fail-on exits 2" {
    run $SH "$SCRIPT" --ignore filevalt
    [ "$status" -eq 2 ]
    [[ "$output" == *"unknown check id 'filevalt'"* ]]
    run $SH "$SCRIPT" --fail-on nope
    [ "$status" -eq 2 ]
}

@test "--remediate-only with a non-remediable id exits 2" {
    run $SH "$SCRIPT" --remediate-only filevault
    [ "$status" -eq 2 ]
}

@test "--fail-on-drift without --baseline exits 2" {
    run $SH "$SCRIPT" --fail-on-drift
    [ "$status" -eq 2 ]
}

@test "http webhook is refused" {
    run $SH "$SCRIPT" --webhook http://example.com/hook
    [ "$status" -eq 2 ]
    MAC_AUDIT_WEBHOOK_URL=http://example.com/hook run $SH "$SCRIPT"
    [ "$status" -eq 2 ]
}

@test "--no-report with --output exits 2" {
    run $SH "$SCRIPT" --no-report --output x.txt
    [ "$status" -eq 2 ]
}

@test "--remediate-apply without root exits 2" {
    if [ "$(id -u)" -eq 0 ]; then skip "running as root"; fi
    run $SH "$SCRIPT" --remediate-apply
    [ "$status" -eq 2 ]
}

@test "policy with WARN above FAIL exits 2" {
    printf 'DISK_WARN=95\nDISK_FAIL=90\n' >p.conf
    run $SH "$SCRIPT" --policy p.conf
    [ "$status" -eq 2 ]
}

@test "--webhook-on rejects other values" {
    run $SH "$SCRIPT" --webhook-on sometimes
    [ "$status" -eq 2 ]
}
