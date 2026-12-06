# Shared setup: source the script (main is guarded, so nothing runs) and give
# each test fresh result arrays and default thresholds.
SCRIPT="${BATS_TEST_DIRNAME}/../../scripts/mac-audit.sh"

load_script() {
    # shellcheck source=../../scripts/mac-audit.sh
    source "$SCRIPT"
    JSON_OUTPUT=true STRICT=false IGNORE_IDS="" FAILON_IDS="" FAIL_ON_DRIFT=false
    BASELINE_FILE="" REMEDIATE_ONLY="" WEBHOOK_ON=always
    PASS_COUNT=0 WARN_COUNT=0 FAIL_COUNT=0 NA_COUNT=0
    R_ID=() R_NAME=() R_STATUS=() R_SEV=() R_MSG=() R_REM=() R_IGN=() R_EVID=()
    DRIFT_REG=() DRIFT_IMP=() DRIFT_NEW=() DRIFT_REM=()
    TIMESTAMP=20261205_120000 HOST_NAME=test-mac
    GREEN='' RED='' YELLOW='' GRAY='' BLUE='' BOLD='' NC=''
    PUBLIC_PORTS_WARN=3 PUBLIC_PORTS_FAIL=5 DISK_WARN=70 DISK_FAIL=90
    MEM_WARN=80 MEM_FAIL=95 CPU_WARN=70 CPU_FAIL=90 ADMINS_WARN=3 ADMINS_FAIL=5
    MIN_MACOS_MAJOR=15
    # Bats owns file descriptor 3 (its TAP stream), which is also the script's
    # report descriptor: send report lines from check_security to /dev/null.
    eval "_check_security_real() $(declare -f check_security | tail -n +2)"
    check_security() { _check_security_real "$@" 3>/dev/null; }
}

# status_of "STATUS|message" -> STATUS
status_of() { printf '%s' "${1%%|*}"; }

# json_ok: stdin must parse as one JSON document
json_ok() { python3 -c 'import json,sys; json.load(sys.stdin)'; }
