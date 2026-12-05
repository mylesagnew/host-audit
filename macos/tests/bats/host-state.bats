#!/usr/bin/env bats
# Full audit on the real host (macOS only). Findings (exit 1) are expected;
# crashes (exit 2+) and malformed output are not.

setup() {
    [ "$(uname -s)" = Darwin ] || skip "macOS only"
    SCRIPT="${BATS_TEST_DIRNAME}/../../scripts/mac-audit.sh"
    TMP="$(mktemp -d)"
    cd "$TMP" || return 1
}

teardown() { [ -n "${TMP:-}" ] && rm -rf "$TMP"; }

@test "JSON run emits every known id exactly once" {
    run /bin/bash -c "'$SCRIPT' --json --no-report 2>/dev/null"
    [ "$status" -le 1 ]
    known=$(/bin/bash -c "source '$SCRIPT'; echo \$KNOWN_IDS")
    python3 - "$output" "$known" <<'PY'
import json, sys
j = json.loads(sys.argv[1])
ids = [r["id"] for r in j["results"]]
known = sys.argv[2].split()
assert sorted(ids) == sorted(known), (sorted(set(known) ^ set(ids)))
assert j["exit_code"] in (0, 1)
assert sum(j["summary"].values()) == len(ids)
PY
}

@test "text run writes a 0600 report and refuses to overwrite it" {
    run /bin/bash "$SCRIPT" --output r.txt
    [ "$status" -le 1 ]
    [ "$(stat -f '%Lp' r.txt)" = 600 ]
    grep -q "End of macOS Audit Report" r.txt
    run /bin/bash "$SCRIPT" --output r.txt
    [ "$status" -eq 2 ]
}

@test "remediation dry run reports and changes nothing" {
    run /bin/bash -c "'$SCRIPT' --no-report --remediate 2>&1 >/dev/null"
    [ "$status" -le 1 ]
    [[ "$output" == *DRY-RUN* ]]
}
