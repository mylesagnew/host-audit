#!/bin/bash
#
# Wrapper for a scheduled mac-audit run (see com.example.mac-audit.plist).
# Writes a text report and a JSON document into an admin-only directory,
# keeps the last 90 runs, and exits with the audit's own exit code
# (0 clean, 1 findings, 2 configuration error).
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin

AUDIT=/usr/local/libexec/mac-audit/mac-audit.sh
POLICY=/usr/local/etc/mac-audit.conf
DIR=/var/root/mac-audit/reports
KEEP=90

mkdir -p "$DIR" && chmod 700 "$DIR" || exit 2
ts=$(date +%Y%m%d_%H%M%S)
args=()
[ -f "$POLICY" ] && args+=(--policy "$POLICY")

/bin/bash "$AUDIT" ${args[@]+"${args[@]}"} --output "$DIR/report-$ts.txt" >/dev/null 2>&1
/bin/bash "$AUDIT" ${args[@]+"${args[@]}"} --json --no-report >"$DIR/audit-$ts.json" 2>/dev/null
rc=$?

# Retention: newest $KEEP of each kind (names sort by timestamp).
for kind in report audit; do
    find "$DIR" -maxdepth 1 -type f -name "$kind-*" | sort -r | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
        rm -f -- "$old"
    done
done
exit "$rc"
