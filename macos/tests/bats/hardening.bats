#!/usr/bin/env bats
# Policy, report-file, gating and drift behaviour.

load helpers

setup() {
    load_script
    TMP=$(mktemp -d)
}

teardown() { rm -rf "$TMP"; }

@test "load_policy applies known keys" {
    printf 'DISK_WARN=60 # comment\n\nMIN_MACOS_MAJOR = 26\n' >"$TMP/p.conf"
    load_policy "$TMP/p.conf"
    [ "$DISK_WARN" = 60 ]
    [ "$MIN_MACOS_MAJOR" = 26 ]
}

@test "load_policy rejects unknown keys and never echoes line content" {
    printf 'SECRET_TOKEN=12345\n' >"$TMP/p.conf"
    run load_policy "$TMP/p.conf"
    [ "$status" -eq 2 ]
    [[ "$output" == *"line 1"* ]]
    [[ "$output" != *SECRET_TOKEN* ]]
}

@test "load_policy rejects non-integers and executable content" {
    printf 'DISK_WARN=$(touch %s/pwned)\n' "$TMP" >"$TMP/p.conf"
    run load_policy "$TMP/p.conf"
    [ "$status" -eq 2 ]
    [ ! -e "$TMP/pwned" ]
}

@test "load_policy refuses world-writable and symlinked files" {
    printf 'DISK_WARN=60\n' >"$TMP/p.conf"
    chmod 666 "$TMP/p.conf"
    run load_policy "$TMP/p.conf"
    [ "$status" -eq 2 ]
    chmod 600 "$TMP/p.conf"
    ln -s "$TMP/p.conf" "$TMP/link.conf"
    run load_policy "$TMP/link.conf"
    [ "$status" -eq 2 ]
}

@test "check_policy_order rejects WARN above FAIL" {
    ADMINS_WARN=6 ADMINS_FAIL=5
    run check_policy_order
    [ "$status" -eq 1 ]
}

@test "safe_open_report creates a 0600 file and refuses to overwrite it" {
    run bash -c "umask 077; source '$SCRIPT'; safe_open_report '$TMP/r.txt'; echo hi >&3"
    [ "$status" -eq 0 ]
    [ "$(stat -f '%Lp' "$TMP/r.txt" 2>/dev/null || stat -c '%a' "$TMP/r.txt")" = 600 ]
    run bash -c "source '$SCRIPT'; safe_open_report '$TMP/r.txt'"
    [ "$status" -eq 2 ]
}

@test "safe_open_report refuses symlinks and unsafe parents" {
    ln -s /dev/null "$TMP/link.txt"
    run bash -c "source '$SCRIPT'; safe_open_report '$TMP/link.txt'"
    [ "$status" -eq 2 ]
    mkdir "$TMP/open" && chmod 777 "$TMP/open"
    run bash -c "source '$SCRIPT'; safe_open_report '$TMP/open/r.txt'"
    [ "$status" -eq 2 ]
}

@test "validate_ids reports the first unknown id" {
    validate_ids "filevault sip" "$KNOWN_IDS"
    run validate_ids "filevault nope" "$KNOWN_IDS"
    [ "$status" -eq 1 ]
    [ "$output" = nope ]
}

@test "compute_exit_code: FAIL gates, WARN gates only with --strict or --fail-on, NA never" {
    check_security sip "SIP" WARN "w"
    check_security filevault "FileVault" NA "n"
    [ "$(compute_exit_code)" = 0 ]
    STRICT=true
    [ "$(compute_exit_code)" = 1 ]
    STRICT=false FAILON_IDS="sip"
    [ "$(compute_exit_code)" = 1 ]
}

@test "compute_exit_code: --ignore keeps a FAIL out of the exit code" {
    IGNORE_IDS=" firewall"
    check_security firewall "Application Firewall" FAIL "off"
    [ "$(compute_exit_code)" = 0 ]
    [ "${R_IGN[0]}" = true ]
}

@test "compute_drift finds regressed, improved, new and removed checks" {
    cat >"$TMP/base.json" <<'JSON'
{"results":[
{"id":"firewall","test":"Application Firewall","status":"PASS"},
{"id":"sip","test":"SIP","status":"FAIL"},
{"id":"old-check","test":"Old","status":"WARN"}
]}
JSON
    BASELINE_FILE="$TMP/base.json"
    check_security firewall "Application Firewall" FAIL "off"
    check_security sip "SIP" PASS "ok"
    check_security gatekeeper "Gatekeeper" PASS "ok"
    compute_drift
    [ "${DRIFT_REG[0]}" = "firewall|PASS|FAIL" ]
    [ "${DRIFT_IMP[0]}" = "sip|FAIL|PASS" ]
    [ "${DRIFT_NEW[0]}" = gatekeeper ]
    [ "${DRIFT_REM[0]}" = "old-check|WARN" ]
    drift_json | json_ok
    FAIL_ON_DRIFT=true IGNORE_IDS="firewall"
    [ "$(compute_exit_code)" = 1 ]
}

@test "remediation allowlist matches REMEDIABLE_IDS exactly" {
    for id in $KNOWN_IDS; do
        if in_list "$id" "$REMEDIABLE_IDS"; then
            [ -n "$(remediation_for "$id")" ]
        else
            [ -z "$(remediation_for "$id")" ]
        fi
    done
}

@test "remediation dry run changes nothing and announces itself" {
    check_security firewall "Application Firewall" FAIL "off"
    check_security sip "SIP" FAIL "off"
    run run_remediation false
    [ "$status" -eq 0 ]
    [[ "$output" == *DRY-RUN* ]]
    [[ "$output" == *"would fix firewall"* ]]
    [[ "$output" != *"sip"* ]]
}

@test "every check id has metadata and is documented" {
    for id in $KNOWN_IDS; do
        meta=$(meta_for "$id")
        case "${meta%%|*}" in critical | high | medium | low | info) ;; *) false ;; esac
        [ -n "${meta#*|}" ]
        grep -q "\`$id\`" "${BATS_TEST_DIRNAME}/../../docs/checks.md"
    done
}

@test "script avoids constructs missing from macOS bash 3.2" {
    ! grep -vE '^[[:space:]]*#' "$SCRIPT" \
        | grep -nE 'declare -A|local -A|mapfile|readarray|\$\{[A-Za-z_]+(,,|\^\^)\}|local -n|declare -n|&>>|\|&'
}

@test "the whole script parses under /bin/bash" {
    if [ ! -x /bin/bash ]; then skip "no /bin/bash"; fi
    /bin/bash -n "$SCRIPT"
}
