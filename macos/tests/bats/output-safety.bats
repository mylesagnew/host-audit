#!/usr/bin/env bats
# Host-derived text must not break terminals or machine consumers.

load helpers

setup() { load_script; }

ESC=$'\033'

@test "sanitize replaces control characters" {
    out=$(sanitize "a${ESC}[31mb"$'\r'"c")
    [[ "$out" != *"$ESC"* ]]
    [[ "$out" != *$'\r'* ]]
}

@test "json_escape escapes quotes and backslashes" {
    [ "$(json_escape 'a"b\c')" = 'a\"b\\c' ]
}

@test "html_escape and md_escape" {
    [ "$(html_escape '<a href="x">&')" = '&lt;a href=&quot;x&quot;&gt;&amp;' ]
    [ "$(md_escape 'a|b')" = 'a\|b' ]
}

@test "hostile message and evidence still give valid JSON, JSONL and SARIF" {
    check_security filevault "FileVault" FAIL "bad \"quote\" \\ ${ESC}[2J" "e=\"x\"${ESC}"
    check_security sip "SIP" PASS "ok"
    emit_json 1 | json_ok
    emit_sarif | json_ok
    emit_jsonl | while IFS= read -r l; do printf '%s' "$l" | json_ok; done
    [[ "$(emit_json 1)" != *"$ESC"* ]]
}

@test "emit_json with zero results is valid (empty arrays under set -u, bash 3.2)" {
    run bash -c "set -u; source '$SCRIPT'
        R_ID=() R_NAME=() R_STATUS=() R_SEV=() R_MSG=() R_REM=() R_IGN=() R_EVID=()
        PASS_COUNT=0 WARN_COUNT=0 FAIL_COUNT=0 NA_COUNT=0 BASELINE_FILE='' TIMESTAMP=20261205_120000 HOST_NAME=h
        emit_json 0; emit_sarif >/dev/null; emit_jsonl; emit_markdown >/dev/null; emit_html >/dev/null; webhook_payload >/dev/null"
    [ "$status" -eq 0 ]
    printf '%s' "$output" | json_ok
}

@test "JSON carries tool identity, severity, cis and evidence" {
    check_security firewall "Application Firewall" FAIL "off" "State=0"
    out=$(emit_json 1)
    python3 - "$out" <<'PY'
import json, sys
j = json.loads(sys.argv[1])
assert j["tool"]["name"] == "mac-audit"
r = j["results"][0]
assert r["id"] == "firewall" and r["severity"] == "high"
assert r["cis"] == ["2.2"] and r["evidence"] == "State=0"
assert r["ignored"] is False
PY
}

@test "webhook payload carries WARN/FAIL only and no evidence" {
    check_security firewall "Application Firewall" FAIL "off" "secret-evidence"
    check_security sip "SIP" PASS "ok"
    out=$(webhook_payload)
    printf '%s' "$out" | json_ok
    [[ "$out" == *'"id":"firewall"'* ]]
    [[ "$out" != *'"id":"sip"'* ]]
    [[ "$out" != *secret-evidence* ]]
}

@test "valid_webhook_url accepts https only, without quotes or spaces" {
    valid_webhook_url "https://hooks.example.com/x/y"
    if valid_webhook_url "http://hooks.example.com/x"; then false; fi
    if valid_webhook_url "https://a.example.com/x y"; then false; fi
    if valid_webhook_url 'https://a.example.com/"x'; then false; fi
    ! valid_webhook_url 'https://a.example.com/\x'
}

@test "markdown and html reports render a result row" {
    check_security sip "SIP" PASS "ok <b>"
    [[ "$(emit_markdown)" == *"| PASS | high | SIP |"* ]]
    out=$(emit_html)
    [[ "$out" == "<!doctype html>"* ]]
    [[ "$out" == *"ok &lt;b&gt;"* ]]
}
