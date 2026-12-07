#!/usr/bin/env bash
#
# mac-audit - security and health audit for a single macOS host.
# Part of host-audit (https://github.com/mylesagnew/host-audit), next to the
# Linux (vps-audit) and Windows Server (winserver-audit) auditors: same
# check-id / status / JSON contract, so the three share dashboards, SIEM
# parsers and baseline tooling.
#
# Design rules (see docs/threat-model.md and macos/docs/threat-model.md):
#   - Read-only unless you ask (--public-ip, --webhook, --remediate-apply).
#   - No false PASS: anything that cannot be verified is NA or WARN, never PASS.
#   - Decision logic lives in pure eval_* functions; the file is sourceable
#     (guarded main) so tests can feed them mocked host state.
#   - Runs on the stock /bin/bash 3.2 that ships with macOS: no associative
#     arrays, mapfile, ${x,,} or namerefs; empty arrays guarded under set -u.
#   - Hardened for root: fixed PATH/IFS, C locale, umask 077, report file
#     opened O_CREAT|O_EXCL, host-derived text stripped of control characters.
#

# Tool identity (COMMIT is stamped in released artifacts by the release workflow)
MAC_AUDIT_VERSION="0.1.1"
MAC_AUDIT_COMMIT="unknown"

# Every check id this script can emit. Used to reject typos in --ignore /
# --fail-on, which would otherwise silently weaken a CI gate.
KNOWN_IDS="filevault sip gatekeeper firewall firewall-stealth auto-updates
system-updates os-version remote-login ssh-root-login ssh-password-auth
screen-sharing file-sharing port-security guest-account auto-login screen-lock
admin-users password-policy mdm-enrollment launchd-unsigned sudo-nopasswd
disk-usage memory-usage cpu-usage"
# The subset with an allowlisted auto-remediation (see remediation_for).
REMEDIABLE_IDS="firewall gatekeeper guest-account auto-login"

# ===========================================================================
# Pure evaluators: NO host access and NO side effects. Each returns a single
# line "STATUS|message" (or, for the threshold primitive, just "STATUS"), so
# they can be unit-tested against mocked host state. The live checks in
# run_checks feed them values gathered from the system.
# ===========================================================================

# status_from_thresholds VALUE WARN_AT FAIL_AT
#   VALUE < WARN_AT => PASS ; VALUE < FAIL_AT => WARN ; else FAIL
#   A non-integer VALUE (the measurement failed) yields NA instead of a bogus
#   FAIL, so a missing tool never masquerades as a finding.
status_from_thresholds() {
    local v="$1" warn_at="$2" fail_at="$3"
    if ! [[ "$v" =~ ^[0-9]+$ ]]; then
        echo NA
    elif [ "$v" -lt "$warn_at" ]; then
        echo PASS
    elif [ "$v" -lt "$fail_at" ]; then
        echo WARN
    else
        echo FAIL
    fi
}

# eval_filevault "$(fdesetup status)"
eval_filevault() {
    case "$1" in
        *"Decryption in progress"*)
            echo "FAIL|FileVault is being turned off (decryption in progress)" ;;
        *"Encryption in progress"*)
            echo "WARN|FileVault encryption is still in progress" ;;
        *"FileVault is On."*)
            echo "PASS|FileVault disk encryption is on" ;;
        *"FileVault is Off."*)
            echo "FAIL|FileVault is off - the startup disk is not encrypted at rest" ;;
        "")
            echo "NA|fdesetup returned nothing" ;;
        *)
            echo "WARN|Unrecognised FileVault status - verify in System Settings > Privacy & Security" ;;
    esac
}

# eval_sip "$(csrutil status)"
eval_sip() {
    case "$1" in
        *"status: enabled."*)
            echo "PASS|System Integrity Protection is enabled" ;;
        *"status: enabled (Custom Configuration)"* | *"Custom Configuration"*)
            echo "WARN|System Integrity Protection runs a custom configuration (some protections off)" ;;
        *"status: disabled"*)
            echo "FAIL|System Integrity Protection is disabled" ;;
        "")
            echo "NA|csrutil returned nothing" ;;
        *)
            echo "WARN|Unrecognised SIP status - verify with 'csrutil status' in recoveryOS" ;;
    esac
}

# eval_gatekeeper "$(spctl --status)"
eval_gatekeeper() {
    case "$1" in
        *"assessments enabled"*) echo "PASS|Gatekeeper is enabled" ;;
        *"assessments disabled"*) echo "FAIL|Gatekeeper is disabled - unsigned apps run without checks" ;;
        "") echo "NA|spctl returned nothing" ;;
        *) echo "WARN|Unrecognised Gatekeeper status" ;;
    esac
}

# eval_firewall STATE  (socketfilterfw --getglobalstate: 0 off, 1 on, 2 block all)
eval_firewall() {
    case "$1" in
        1) echo "PASS|Application firewall is on" ;;
        2) echo "PASS|Application firewall is on and blocks all incoming connections" ;;
        0) echo "FAIL|Application firewall is off" ;;
        *) echo "NA|Could not read the application firewall state" ;;
    esac
}

# eval_firewall_stealth "$(socketfilterfw --getstealthmode)"
eval_firewall_stealth() {
    case "$1" in
        *"stealth mode is on"* | *"stealth mode enabled"* | *"Stealth mode enabled"*)
            echo "PASS|Stealth mode is on (no reply to probes and ICMP ping)" ;;
        *"stealth mode is off"* | *"stealth mode disabled"* | *"Stealth mode disabled"*)
            echo "WARN|Stealth mode is off - the Mac answers ping and closed-port probes" ;;
        *) echo "NA|Could not read the firewall stealth mode" ;;
    esac
}

# eval_auto_updates CHECK DOWNLOAD CRITICAL CONFIGDATA MACOS
#   Each is 0, 1 or "" (key absent = the macOS default: on, except
#   AutomaticallyInstallMacOSUpdates which defaults to off).
eval_auto_updates() {
    local check="${1:-1}" download="${2:-1}" critical="${3:-1}" config="${4:-1}" macos="${5:-0}"
    if [ "$check" = 0 ]; then
        echo "FAIL|Automatic update checks are off"
    elif [ "$critical" = 0 ] || [ "$config" = 0 ]; then
        echo "FAIL|Security responses or system data files are not installed automatically"
    elif [ "$download" = 0 ]; then
        echo "WARN|Updates are checked but not downloaded automatically"
    elif [ "$macos" != 1 ]; then
        echo "WARN|macOS updates are not installed automatically (security responses are)"
    else
        echo "PASS|Automatic checks, downloads, security responses and macOS updates are on"
    fi
}

# is_security_update NAME -> 0 when the update name looks security-relevant
#   (macOS itself, Background Security Improvements, Rapid Security Responses,
#   Safari, XProtect / MRT data: "Security" covers the two response types).
is_security_update() {
    case "$1" in
        *macOS* | *Security* | *Safari* | *XProtect* | *MRT*) return 0 ;;
        *) return 1 ;;
    esac
}

# eval_system_updates SEC_COUNT OTHER_COUNT AGE_DAYS REPORTED_COUNT
#   From the locally cached result of the last background check (no network
#   call). AGE_DAYS is empty if there has never been a successful check.
#   REPORTED_COUNT is LastRecommendedUpdatesAvailable, which can be non-zero
#   while the detailed list is empty.
eval_system_updates() {
    local sec="${1:-0}" other="${2:-0}" age="$3" reported="${4:-0}"
    if [ "$sec" -gt 0 ]; then
        echo "FAIL|$sec security or macOS update(s) pending"
    elif [ -z "$age" ]; then
        echo "WARN|No successful software update check on record - update status unknown"
    elif [ "$other" -gt 0 ]; then
        echo "WARN|$other non-security update(s) pending"
    elif [[ "$reported" =~ ^[0-9]+$ ]] && [ "$reported" -gt 0 ]; then
        echo "WARN|$reported update(s) reported available but not itemised in the cache - run 'softwareupdate -l'"
    elif [ "$age" -gt 7 ]; then
        echo "WARN|No pending updates, but the last successful check was $age days ago"
    else
        echo "PASS|No pending updates (last check $age day(s) ago)"
    fi
}

# eval_os_version MAJOR MIN_MAJOR
eval_os_version() {
    local major="$1" min="$2"
    if ! [[ "$major" =~ ^[0-9]+$ ]]; then
        echo "NA|Could not read the macOS version"
    elif [ "$major" -lt "$min" ]; then
        echo "FAIL|macOS $major is older than the minimum supported major version $min"
    else
        echo "PASS|macOS $major meets the minimum major version $min"
    fi
}

# eval_listener ID-LABEL true|false WARN-REASON
eval_listener() {
    local label="$1" on="$2" why="$3"
    if [ "$on" = true ]; then
        echo "WARN|$label is on - $why"
    else
        echo "PASS|$label is off"
    fi
}

eval_ssh_root_login() {
    case "$1" in
        no)
            echo "PASS|Root login is disabled (PermitRootLogin no)" ;;
        prohibit-password | forced-commands-only | without-password)
            echo "WARN|Root login restricted to keys only ($1) - set 'PermitRootLogin no'" ;;
        *)
            echo "FAIL|Root login is allowed ($1) - set 'PermitRootLogin no'" ;;
    esac
}

# eval_ssh_password PASSWORDAUTH KBDINTERACTIVE USEPAM
#   On macOS, UsePAM yes + KbdInteractiveAuthentication yes still accepts a
#   password even when PasswordAuthentication is no, so both must be off.
eval_ssh_password() {
    local pa="$1" kbd="$2" pam="$3"
    if [ "$pa" = yes ]; then
        echo "FAIL|SSH password authentication is enabled (PasswordAuthentication yes)"
    elif [ "$kbd" = yes ] && [ "$pam" = yes ]; then
        echo "FAIL|SSH accepts passwords through PAM keyboard-interactive (KbdInteractiveAuthentication yes)"
    else
        echo "PASS|SSH password and keyboard-interactive authentication are disabled"
    fi
}

# downgrade_unverified "STATUS|message"
#   Used when an SSH verdict came from reading sshd_config instead of the
#   daemon's effective config (`sshd -T`, needs root). The file parser cannot
#   resolve Match blocks, so a PASS there is not proof: report WARN instead.
downgrade_unverified() {
    local res="$1"
    case "${res%%|*}" in
        PASS) echo "WARN|${res#*|} [unverified: effective config unavailable, run as root]" ;;
        *) echo "$res [unverified: effective config unavailable, run as root]" ;;
    esac
}

# netstat_listeners: read `netstat -an -p tcp` on stdin, print one "addr:port"
#   per LISTEN socket. macOS writes the local address as addr.port (the port
#   follows the LAST dot, including for IPv6 such as ::1.8021 and *.22).
netstat_listeners() {
    local proto local_addr rest
    while read -r proto _ _ local_addr rest; do
        case "$proto" in tcp4 | tcp6 | tcp46) ;; *) continue ;; esac
        case "$rest" in *LISTEN*) ;; *) continue ;; esac
        printf '%s:%s\n' "${local_addr%.*}" "${local_addr##*.}"
    done
}

# listener_on PORT: read "addr:port" lines on stdin; succeed if PORT listens
#   on a non-loopback address.
listener_on() {
    local entry
    while IFS= read -r entry; do
        [ "${entry##*:}" = "$1" ] || continue
        [ "$(classify_listen_addr "${entry%:*}")" = public ] && return 0
    done
    return 1
}

# classify_listen_addr ADDR -> "loopback" | "public"
#   Strips IPv6 brackets and an interface zone suffix (fe80::1%lo0). The whole
#   127.0.0.0/8 block is loopback, including IPv4-mapped ::ffff:127.x.
#   Anything else, including the wildcard *, is reachable from outside.
classify_listen_addr() {
    local addr="$1"
    addr=${addr#[}
    addr=${addr%]}
    addr=${addr%%%*}
    case "$addr" in
        127.* | ::ffff:127.* | ::1 | localhost) echo loopback ;;
        *) echo public ;;
    esac
}

# ports_summary: read "addr:port" lines on stdin, echo
#   "PUB_N|PUB_CSV|DYN_N" where PUB counts unique non-loopback ports below
#   49152 and DYN counts unique non-loopback ports in the dynamic range
#   (rapportd, AirPlay and RPC-style helpers that move around).
ports_summary() {
    local entry port addr pub="" dyn="" pn=0 dn=0 pc=""
    while IFS= read -r entry; do
        [ -z "$entry" ] && continue
        port=${entry##*:}
        addr=${entry%:*}
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        [ "$(classify_listen_addr "$addr")" = public ] || continue
        if [ "$port" -ge 49152 ]; then
            dyn="$dyn$port"$'\n'
        else
            pub="$pub$port"$'\n'
        fi
    done
    if [ -n "$pub" ]; then
        pc=$(printf '%s' "$pub" | sort -un | tr '\n' ',' | sed 's/,$//')
        pn=$(printf '%s' "$pub" | sort -un | grep -c .)
    fi
    [ -n "$dyn" ] && dn=$(printf '%s' "$dyn" | sort -un | grep -c .)
    printf '%s|%s|%s\n' "$pn" "$pc" "$dn"
}

# eval_guest GUESTENABLED (0, 1 or "" for absent)
eval_guest() {
    if [ "$1" = 1 ] || [ "$1" = true ]; then
        echo "FAIL|The guest account is enabled"
    else
        echo "PASS|The guest account is disabled"
    fi
}

# eval_auto_login AUTOLOGINUSER KCPASSWORD_PRESENT(true|false)
eval_auto_login() {
    if [ -n "$1" ]; then
        echo "FAIL|Automatic login is enabled for '$1'"
    elif [ "$2" = true ]; then
        echo "FAIL|/etc/kcpassword exists (stored automatic-login password)"
    else
        echo "PASS|Automatic login is disabled"
    fi
}

# eval_screen_lock "$(sysadminctl -screenLock status 2>&1)"
#   macOS asks for the password this long after sleep or the screen saver.
eval_screen_lock() {
    local out="$1" re='screenLock delay is ([0-9]+) seconds' n
    case "$out" in
        *"screenLock is immediate"*)
            echo "PASS|Password required immediately after sleep or screen saver"
            return ;;
        *"screenLock is off"*)
            echo "FAIL|No password is required after sleep or screen saver"
            return ;;
    esac
    if [[ "$out" =~ $re ]]; then
        n=${BASH_REMATCH[1]}
        if [ "$n" -le 5 ]; then
            echo "PASS|Password required ${n}s after sleep or screen saver"
        elif [ "$n" -le 300 ]; then
            echo "WARN|Password required only ${n}s after sleep or screen saver - set 'Immediately'"
        else
            echo "FAIL|Password required only ${n}s after sleep or screen saver - set 'Immediately'"
        fi
    else
        echo "NA|Could not read the screen-lock delay (needs a logged-in user session)"
    fi
}

# password_min_length: read `pwpolicy -getaccountpolicies` on stdin, print the
#   largest N from any "matches '.{N," content rule (empty when none).
password_min_length() {
    grep -oE "matches '\\.\\{[0-9]+," | grep -oE '[0-9]+' | sort -n | tail -1
}

# eval_password_policy MINLEN
eval_password_policy() {
    local n="$1"
    if [ -z "$n" ]; then
        echo "WARN|No minimum password length policy found - set one with a configuration profile"
    elif [ "$n" -lt 12 ]; then
        echo "FAIL|Minimum password length is $n - require 12 or more"
    else
        echo "PASS|Minimum password length is $n"
    fi
}

# eval_mdm "$(profiles status -type enrollment)"
eval_mdm() {
    case "$1" in
        *"MDM enrollment: Yes"*) echo "PASS|Enrolled in MDM ($(printf '%s' "$1" | grep 'MDM enrollment' | sed 's/^MDM enrollment: //'))" ;;
        *"MDM enrollment: No"*) echo "WARN|Not enrolled in MDM - settings are not centrally enforced or recoverable" ;;
        *) echo "NA|Could not read MDM enrollment status" ;;
    esac
}

# eval_launchd TOTAL UNSIGNED ADHOC MISSING UNVERIFIED LIST
#   UNSIGNED counts programs with no or an invalid signature; ADHOC those
#   signed without an identity; MISSING plists whose program does not exist;
#   UNVERIFIED those that could not be checked (unreadable, BundleProgram).
eval_launchd() {
    local total="$1" bad="$2" adhoc="$3" missing="$4" unver="$5" list="$6"
    if [ "$bad" -gt 0 ]; then
        echo "FAIL|$bad of $total launch daemon/agent program(s) unsigned or with an invalid signature:$list"
    elif [ "$adhoc" -gt 0 ] || [ "$missing" -gt 0 ]; then
        echo "WARN|$adhoc ad-hoc signed, $missing missing, $unver unverified among $total launch item(s):$list"
    elif [ "$unver" -gt 0 ]; then
        echo "WARN|$unver of $total launch item(s) could not be verified (run as root):$list"
    elif [ "$total" -eq 0 ]; then
        echo "PASS|No third-party launch daemons or agents"
    else
        echo "PASS|All $total third-party launch daemon/agent programs carry a valid signature"
    fi
}

# eval_sudo_nopasswd COUNT LIST
eval_sudo_nopasswd() {
    if [ "$1" -gt 0 ]; then
        echo "WARN|$1 sudoers rule(s) grant NOPASSWD:$2"
    else
        echo "PASS|No NOPASSWD sudoers rules"
    fi
}

# validate_ids "ID ID ..." "ALLOWED ..." -> prints the first unknown id and
# returns 1, or returns 0 if every id is allowed.
validate_ids() {
    local id allowed="${2//$'\n'/ }"
    for id in $1; do
        in_list "$id" "$allowed" || {
            printf '%s' "$id"
            return 1
        }
    done
    return 0
}

# valid_webhook_url URL -> 0 if acceptable.
#   https only (findings must not cross the network in clear text), and no
#   whitespace, quotes, backslashes or control characters, so the value can be
#   written safely into a curl config line.
valid_webhook_url() {
    local u="$1"
    case "$u" in https://?*) ;; *) return 1 ;; esac
    case "$u" in *[[:space:]]* | *\"* | *\\* | *[[:cntrl:]]*) return 1 ;; esac
    return 0
}

# check_trusted_file PATH LABEL
#   Policy and baseline files steer the verdict (thresholds / what counts as a
#   regression). Refuse non-regular files (a FIFO or /dev/zero would hang the
#   parser), world-writable files, and, when running as root, files owned by
#   another user - any of which would let a non-root user tune a root audit.
check_trusted_file() {
    local f="$1" label="$2" owner
    if [ -L "$f" ] || [ ! -f "$f" ] || [ ! -r "$f" ]; then
        printf 'error: %s must be a readable regular file (not a symlink): %s\n' "$label" "$f" >&2
        return 1
    fi
    if [ -n "$(find "$f" -maxdepth 0 -perm -0002 2>/dev/null)" ]; then
        printf 'error: refusing world-writable %s: %s\n' "$label" "$f" >&2
        return 1
    fi
    if [ "$(id -u)" -eq 0 ]; then
        owner=$(stat -f '%u' -- "$f" 2>/dev/null || echo unknown)
        if [ "$owner" != 0 ]; then
            printf 'error: running as root but %s is not owned by root: %s\n' "$label" "$f" >&2
            return 1
        fi
    fi
    return 0
}

# meta_for ID -> "severity|remediation"
meta_for() {
    case "$1" in
        filevault) echo "high|Turn on FileVault (System Settings > Privacy & Security > FileVault) and escrow the recovery key." ;;
        sip) echo "high|Re-enable SIP from recoveryOS: csrutil enable, then restart." ;;
        gatekeeper) echo "high|Re-enable Gatekeeper: sudo spctl --global-enable (or --master-enable on older macOS)." ;;
        firewall) echo "high|Turn on the application firewall: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on." ;;
        firewall-stealth) echo "low|Turn on stealth mode: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on." ;;
        auto-updates) echo "medium|Turn on every option in System Settings > General > Software Update > Automatic Updates (or enforce with a profile)." ;;
        system-updates) echo "high|Install pending updates: softwareupdate -l, then softwareupdate -ia (or System Settings > General > Software Update)." ;;
        os-version) echo "medium|Upgrade to a macOS release that still receives security updates." ;;
        remote-login) echo "low|Turn off Remote Login (sudo systemsetup -setremotelogin off) unless SSH is needed." ;;
        ssh-root-login) echo "high|Add 'PermitRootLogin no' to a file in /etc/ssh/sshd_config.d/ that sorts first." ;;
        ssh-password-auth) echo "high|Set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no' and use keys." ;;
        screen-sharing) echo "medium|Turn off Screen Sharing and Remote Management (System Settings > General > Sharing) unless needed." ;;
        file-sharing) echo "low|Turn off File Sharing (System Settings > General > Sharing) unless needed." ;;
        port-security) echo "high|Turn off sharing services you do not use, or let the firewall block them." ;;
        guest-account) echo "medium|Disable the guest account: sudo sysadminctl -guestAccount off." ;;
        auto-login) echo "high|Turn off automatic login (System Settings > Users & Groups) and remove /etc/kcpassword." ;;
        screen-lock) echo "medium|Require a password immediately after sleep or screen saver (System Settings > Lock Screen)." ;;
        admin-users) echo "medium|Use a standard account day to day; keep administrators to the minimum." ;;
        password-policy) echo "medium|Enforce a minimum length of 12+ with a configuration profile (or pwpolicy)." ;;
        mdm-enrollment) echo "low|Enroll the Mac in MDM so security settings are enforced and recoverable." ;;
        launchd-unsigned) echo "high|Investigate unsigned launch daemons/agents in /Library/Launch*; remove or replace them." ;;
        sudo-nopasswd) echo "medium|Remove NOPASSWD from sudoers rules unless strictly required (visudo)." ;;
        disk-usage) echo "medium|Free space on the data volume before it fills (updates and logging need room)." ;;
        memory-usage) echo "low|Investigate memory pressure (Activity Monitor > Memory)." ;;
        cpu-usage) echo "low|Investigate sustained CPU load (Activity Monitor > CPU)." ;;
        *) echo "info|" ;;
    esac
}

# cis_for ID -> space-separated, INDICATIVE section references into the CIS
#   Apple macOS Benchmark (1 Updates, 2.2 Network, 2.3 Sharing, 2.6 Privacy &
#   Security, 2.10 Lock Screen, 2.13 Users & Groups, 5.1 File System, 5.2
#   Passwords, 5.4 sudo). Section numbers move between benchmark versions;
#   verify against the exact version you must meet.
cis_for() {
    case "$1" in
        auto-updates | system-updates | os-version) echo "1" ;;
        firewall | firewall-stealth) echo "2.2" ;;
        remote-login | screen-sharing | file-sharing) echo "2.3" ;;
        filevault | gatekeeper) echo "2.6" ;;
        screen-lock) echo "2.10" ;;
        guest-account | auto-login) echo "2.13" ;;
        sip) echo "5.1" ;;
        password-policy) echo "5.2" ;;
        sudo-nopasswd) echo "5.4" ;;
        *) echo "" ;;
    esac
}

# POLICY_KEYS: the threshold names a --policy file may set, as PREFIX pairs.
POLICY_PREFIXES="PUBLIC_PORTS DISK MEM CPU ADMINS"

# load_policy FILE
#   Safely apply threshold overrides from a KEY=INT file (no `source`, so no
#   arbitrary code execution). Only known keys are accepted. Errors cite the
#   line NUMBER, never the line content: under a restricted sudo rule, echoing
#   content would turn --policy into a way to read root-only files.
load_policy() {
    local file="$1" line key val n=0
    check_trusted_file "$file" "policy file" || exit 2
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        line=${line%%#*}
        line=$(printf '%s' "$line" | tr -d '[:space:]')
        [ -z "$line" ] && continue
        case "$line" in
            *=*)
                key=${line%%=*}
                val=${line#*=}
                ;;
            *)
                echo "error: policy line $n is not KEY=INTEGER: $file" >&2
                exit 2
                ;;
        esac
        case "$key" in
            PUBLIC_PORTS_WARN | PUBLIC_PORTS_FAIL | DISK_WARN | DISK_FAIL | \
                MEM_WARN | MEM_FAIL | CPU_WARN | CPU_FAIL | ADMINS_WARN | ADMINS_FAIL | \
                MIN_MACOS_MAJOR) ;;
            *)
                echo "error: unknown policy key on line $n: $file" >&2
                exit 2
                ;;
        esac
        # Bounded length guards against arithmetic overflow in later comparisons.
        [[ "$val" =~ ^[0-9]{1,9}$ ]] || {
            echo "error: policy value for $key (line $n) must be an integer: $file" >&2
            exit 2
        }
        printf -v "$key" '%s' "$((10#$val))"
    done <"$file"
}

# check_policy_order: every *_WARN must be <= its *_FAIL, or the PASS/WARN/FAIL
# bands collapse in a way that is almost certainly a typo.
check_policy_order() {
    local p w f
    for p in $POLICY_PREFIXES; do
        w="${p}_WARN" f="${p}_FAIL"
        if [ "${!w}" -gt "${!f}" ]; then
            echo "error: policy ${w} (${!w}) is greater than ${f} (${!f})" >&2
            return 1
        fi
    done
    return 0
}

# ===========================================================================
# Output helpers and result tracking
# ===========================================================================

# sanitize STRING: replace control characters (ESC, CR, NUL-adjacent bytes...)
#   with '?'. Messages embed host-derived data such as file paths and hostnames;
#   a launchd plist path named with ANSI escape sequences must not be able to rewrite the
#   operator's terminal or break JSON consumers.
sanitize() {
    local s="$1"
    s=${s//$'\n'/ }
    s=${s//$'\t'/ }
    s=${s//[[:cntrl:]]/?}
    printf '%s' "$s"
}

json_escape() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    # JSON forbids raw control characters in strings; sanitise any that remain.
    s=$(sanitize "$s")
    printf '%s' "$s"
}

# json_array_from_list "a b c" -> ["a","b","c"]  (empty list -> [])
json_array_from_list() {
    local item first=1
    printf '['
    for item in $1; do
        [ "$first" -eq 1 ] || printf ','
        printf '"%s"' "$(json_escape "$item")"
        first=0
    done
    printf ']'
}

# html_escape / md_escape for the human report formats
html_escape() {
    local s="$1"
    s=${s//&/\&amp;}
    s=${s//</\&lt;}
    s=${s//>/\&gt;}
    s=${s//\"/\&quot;}
    s=${s//\'/\&#39;}
    printf '%s' "$s"
}

md_escape() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//|/\\|}
    s=${s//$'\n'/ }
    printf '%s' "$s"
}

# safe_open_report PATH
#   Validate a (possibly user-supplied) report path and open it on FD 3.
#   Race-free: the friendly checks are advisory, but the actual creation uses a
#   single atomic O_CREAT|O_EXCL open (via noclobber) that fails without writing
#   if the path was swapped for a file or symlink after the checks (TOCTOU).
#   O_EXCL also refuses a symlink at the final path component, giving the same
#   protection as O_NOFOLLOW for the created file. umask 077 makes the new file
#   mode 0600, so there is no post-open chmod (which would re-open the path by
#   name and re-open the race).
safe_open_report() {
    local path="$1" parent
    parent=$(dirname -- "$path")

    if [ ! -d "$parent" ]; then
        printf 'error: output parent directory does not exist: %s\n' "$parent" >&2
        exit 2
    fi
    # Refuse a world-writable parent that lacks the sticky bit: another user
    # could create or swap the path out from under us. Sticky dirs (e.g. /tmp,
    # mode 1777) are fine because only the owner can rename/delete entries.
    if [ -n "$(find "$parent" -maxdepth 0 -type d -perm -0002 ! -perm -1000 2>/dev/null)" ]; then
        printf 'error: refusing to write into a world-writable directory without the sticky bit: %s\n' "$parent" >&2
        exit 2
    fi
    if [ -L "$path" ]; then
        printf 'error: refusing to write report through a symlink: %s\n' "$path" >&2
        exit 2
    fi
    if [ -e "$path" ] && [ ! -f "$path" ]; then
        printf 'error: refusing to write report to a non-regular file: %s\n' "$path" >&2
        exit 2
    fi
    if [ -f "$path" ]; then
        printf 'error: refusing to overwrite existing output file: %s\n' "$path" >&2
        exit 2
    fi

    # Atomic O_CREAT|O_EXCL open (noclobber). O_NOFOLLOW-equivalent: refuses a
    # symlink final component and never overwrites an existing file.
    if ! {
        set -o noclobber
        exec 3>"$path"
    } 2>/dev/null; then
        set +o noclobber
        printf 'error: refusing to create report (path exists or was swapped): %s\n' "$path" >&2
        exit 2
    fi
    set +o noclobber
}

# say(): human console output, suppressed in machine-output modes.
#   printf '%s' (not `echo -e`) so backslash sequences inside host-derived text
#   are printed literally instead of being interpreted. The colour variables
#   already hold real escape bytes.
say() { $JSON_OUTPUT || printf '%s\n' "$1"; }

print_header() {
    local header="$1"
    say ""
    say "${BLUE}${BOLD}$header${NC}"
    {
        echo ""
        echo "$header"
        echo "================================"
    } >&3
}

print_info() {
    local label="$1" value
    value=$(sanitize "$2")
    say "${BOLD}$label:${NC} $value"
    echo "$label: $value" >&3
}

# check_security ID NAME STATUS MESSAGE
#   ID is a stable, machine-readable identifier (kebab-case) that does not change
#   when the human NAME or MESSAGE wording changes. STATUS is PASS|WARN|FAIL|NA
#   (NA = not applicable to this host; never affects the exit code). Severity and
#   remediation are looked up from meta_for(ID). Results are stored in parallel
#   arrays so JSON / JSONL / SARIF all emit from one source.
check_security() {
    local id="$1" test_name="$2" status="$3" message evidence meta severity remediation
    local ignored=false suffix=""
    message=$(sanitize "$4")
    evidence=$(sanitize "${5:-}")
    meta=$(meta_for "$id")
    severity=${meta%%|*}
    remediation=${meta#*|}
    case " $IGNORE_IDS " in *" $id "*) ignored=true suffix=" ${GRAY}(ignored)${NC}" ;; esac
    case $status in
        PASS)
            PASS_COUNT=$((PASS_COUNT + 1))
            say "${GREEN}[PASS]${NC} $test_name ${GRAY}- $message${NC}$suffix"
            ;;
        WARN)
            WARN_COUNT=$((WARN_COUNT + 1))
            say "${YELLOW}[WARN]${NC} $test_name ${GRAY}- $message${NC}$suffix"
            ;;
        FAIL)
            FAIL_COUNT=$((FAIL_COUNT + 1))
            say "${RED}[FAIL]${NC} $test_name ${GRAY}- $message${NC}$suffix"
            ;;
        NA)
            NA_COUNT=$((NA_COUNT + 1))
            say "${GRAY}[N/A]${NC} $test_name ${GRAY}- $message${NC}"
            ;;
    esac
    {
        $ignored && echo "[$status] $test_name - $message (ignored)" || echo "[$status] $test_name - $message"
        echo ""
    } >&3
    R_ID+=("$id")
    R_NAME+=("$test_name")
    R_STATUS+=("$status")
    R_SEV+=("$severity")
    R_MSG+=("$message")
    R_REM+=("$remediation")
    R_IGN+=("$ignored")
    R_EVID+=("$evidence")
}

# report STATUS_MESSAGE ID NAME [EVIDENCE]
#   Split a "STATUS|message" evaluator result and record it under ID/NAME.
report() {
    local res="$1" id="$2" name="$3" evidence="${4:-}"
    check_security "$id" "$name" "${res%%|*}" "${res#*|}" "$evidence"
}

# report_threshold ID NAME VALUE WARN_AT FAIL_AT EVIDENCE PASS_MSG WARN_MSG FAIL_MSG
#   Shared path for every threshold-based check. If VALUE could not be measured
#   (empty / non-numeric) the check is recorded as NA rather than a false FAIL.
report_threshold() {
    local id="$1" name="$2" value="$3" warn_at="$4" fail_at="$5" evidence="$6"
    case "$(status_from_thresholds "$value" "$warn_at" "$fail_at")" in
        PASS) check_security "$id" "$name" PASS "$7" "$evidence" ;;
        WARN) check_security "$id" "$name" WARN "$8" "$evidence" ;;
        FAIL) check_security "$id" "$name" FAIL "$9" "$evidence" ;;
        *) check_security "$id" "$name" NA "Could not measure on this host (required tool missing or unreadable)" ;;
    esac
}

# host_name: hostname without depending on the `hostname` binary .
host_name() {
    if [ -n "${HOST_NAME:-}" ]; then
        printf '%s' "$HOST_NAME"
    else
        hostname 2>/dev/null || uname -n
    fi
}

# in_list ID SPACE_DELIMITED_LIST -> true/false membership
in_list() {
    case " $2 " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# compute_exit_code -> 0/1, honouring --strict, --ignore, --fail-on, --fail-on-drift.
compute_exit_code() {
    local i id st ec=0
    for i in "${!R_ID[@]}"; do
        id=${R_ID[$i]}
        st=${R_STATUS[$i]}
        [ "${R_IGN[$i]}" = true ] && continue # ignored: never gates
        [ "$st" = FAIL ] && ec=1
        if $STRICT && [ "$st" = WARN ]; then ec=1; fi
        if in_list "$id" "$FAILON_IDS"; then
            case "$st" in FAIL | WARN) ec=1 ;; esac
        fi
    done
    if $FAIL_ON_DRIFT && [ "${#DRIFT_REG[@]}" -gt 0 ]; then ec=1; fi
    echo "$ec"
}

result_json_object() {
    local i="$1"
    printf '{"id":"%s","test":"%s","status":"%s","severity":"%s","message":"%s","remediation":"%s","cis":%s,"evidence":"%s","ignored":%s}' \
        "$(json_escape "${R_ID[$i]}")" "$(json_escape "${R_NAME[$i]}")" "${R_STATUS[$i]}" \
        "$(json_escape "${R_SEV[$i]}")" "$(json_escape "${R_MSG[$i]}")" "$(json_escape "${R_REM[$i]}")" \
        "$(json_array_from_list "$(cis_for "${R_ID[$i]}")")" "$(json_escape "${R_EVID[$i]}")" \
        "${R_IGN[$i]}"
}

emit_json() {
    local exit_code="$1" i sep n=${#R_ID[@]}
    printf '{\n'
    printf '  "tool": { "name": "mac-audit", "version": "%s", "commit": "%s" },\n' \
        "$(json_escape "$MAC_AUDIT_VERSION")" "$(json_escape "$MAC_AUDIT_COMMIT")"
    printf '  "timestamp": "%s",\n' "$TIMESTAMP"
    printf '  "hostname": "%s",\n' "$(json_escape "$(host_name)")"
    printf '  "summary": { "pass": %d, "warn": %d, "fail": %d, "not_applicable": %d },\n' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    printf '  "exit_code": %d,\n' "$exit_code"
    [ -n "$BASELINE_FILE" ] && printf '  "drift": %s,\n' "$(drift_json)"
    printf '  "results": [\n'
    for i in "${!R_ID[@]}"; do
        sep=","
        [ "$i" -eq "$((n - 1))" ] && sep=""
        printf '    %s%s\n' "$(result_json_object "$i")" "$sep"
    done
    printf '  ]\n}\n'
}

# JSONL: one self-contained JSON object per line (hostname/timestamp inlined).
emit_jsonl() {
    local i host obj
    host=$(json_escape "$(host_name)")
    for i in "${!R_ID[@]}"; do
        obj=$(result_json_object "$i")
        printf '{"hostname":"%s","timestamp":"%s",%s\n' "$host" "$TIMESTAMP" "${obj#\{}"
    done
}

# Markdown report (human-friendly, shareable).
# shellcheck disable=SC2016  # backticks in printf format strings are literal Markdown
emit_markdown() {
    local i cis
    printf '# macOS Security Audit\n\n'
    printf -- '- **Host:** %s\n' "$(md_escape "$(host_name)")"
    printf -- '- **Generated:** %s\n' "$TIMESTAMP"
    printf -- '- **Tool:** mac-audit %s (%s)\n' "$MAC_AUDIT_VERSION" "$MAC_AUDIT_COMMIT"
    printf -- '- **Summary:** PASS %d · WARN %d · FAIL %d · NA %d\n\n' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    printf '| Status | Severity | Check | Finding | CIS | Remediation |\n'
    printf '|--------|----------|-------|---------|-----|-------------|\n'
    for i in "${!R_ID[@]}"; do
        cis=$(cis_for "${R_ID[$i]}")
        printf '| %s | %s | %s | %s | %s | %s |\n' \
            "${R_STATUS[$i]}$([ "${R_IGN[$i]}" = true ] && printf ' (ignored)')" \
            "$(md_escape "${R_SEV[$i]}")" "$(md_escape "${R_NAME[$i]}")" \
            "$(md_escape "${R_MSG[$i]}")" "$(md_escape "${cis:--}")" \
            "$(md_escape "${R_REM[$i]}")"
    done
    printf '\n'
    if [ -n "$BASELINE_FILE" ]; then
        local e
        printf '## Drift vs baseline\n\n'
        printf -- '- Baseline: `%s`\n' "$(md_escape "$BASELINE_FILE")"
        printf -- '- Regressed: %d · Improved: %d · New: %d · Removed: %d\n\n' \
            "${#DRIFT_REG[@]}" "${#DRIFT_IMP[@]}" "${#DRIFT_NEW[@]}" "${#DRIFT_REM[@]}"
        for e in ${DRIFT_REG[@]+"${DRIFT_REG[@]}"}; do
            printf -- '- ⬆️ **regressed** `%s`: %s\n' "${e%%|*}" "$(md_escape "${e#*|}")"
        done
        for e in ${DRIFT_IMP[@]+"${DRIFT_IMP[@]}"}; do
            printf -- '- ⬇️ improved `%s`: %s\n' "${e%%|*}" "$(md_escape "${e#*|}")"
        done
        printf '\n'
    fi
}

# Self-contained HTML report (inline CSS; no external assets).
emit_html() {
    local i cls cis
    printf '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    printf '<meta name="viewport" content="width=device-width,initial-scale=1">'
    printf '<title>macOS Security Audit — %s</title>' "$(html_escape "$(host_name)")"
    printf '<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1a1a1a}'
    printf 'table{border-collapse:collapse;width:100%%}th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top}'
    printf 'th{background:#f4f4f4}.PASS{color:#137333}.WARN{color:#a56100}.FAIL{color:#b00020;font-weight:600}.NA{color:#666}'
    printf '.sev{text-transform:capitalize}.muted{color:#666}code{background:#f4f4f4;padding:.1rem .3rem;border-radius:3px}</style></head><body>'
    printf '<h1>macOS Security Audit</h1>'
    printf '<p class="muted">Host <b>%s</b> · %s · mac-audit %s (%s)</p>' \
        "$(html_escape "$(host_name)")" "$TIMESTAMP" \
        "$(html_escape "$MAC_AUDIT_VERSION")" "$(html_escape "$MAC_AUDIT_COMMIT")"
    printf '<p>Summary: <span class="PASS">PASS %d</span> · <span class="WARN">WARN %d</span> · <span class="FAIL">FAIL %d</span> · <span class="NA">NA %d</span></p>' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    printf '<table><thead><tr><th>Status</th><th>Severity</th><th>Check</th><th>Finding</th><th>CIS</th><th>Remediation</th></tr></thead><tbody>'
    for i in "${!R_ID[@]}"; do
        cls=${R_STATUS[$i]}
        cis=$(cis_for "${R_ID[$i]}")
        printf '<tr><td class="%s">%s%s</td><td class="sev">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' \
            "$cls" "$cls" "$([ "${R_IGN[$i]}" = true ] && printf ' (ignored)')" \
            "$(html_escape "${R_SEV[$i]}")" "$(html_escape "${R_NAME[$i]}")" \
            "$(html_escape "${R_MSG[$i]}")" "$(html_escape "${cis:--}")" \
            "$(html_escape "${R_REM[$i]}")"
    done
    printf '</tbody></table></body></html>\n'
}

# SARIF helpers (pure).
sarif_level() {
    case "$1" in
        FAIL) echo error ;;
        WARN) echo warning ;;
        PASS) echo note ;;
        *) echo none ;; # NA
    esac
}

sarif_security_severity() {
    case "$1" in
        critical) echo 9.5 ;;
        high) echo 8.0 ;;
        medium) echo 5.0 ;;
        low) echo 3.0 ;;
        *) echo 1.0 ;; # info
    esac
}

# SARIF 2.1.0 for GitHub code-scanning ingestion.
emit_sarif() {
    local i sep n=${#R_ID[@]}
    printf '{\n'
    # shellcheck disable=SC2016  # $schema is a literal SARIF key, not a variable
    printf '  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",\n'
    printf '  "version": "2.1.0",\n'
    printf '  "runs": [\n    {\n'
    printf '      "tool": { "driver": {\n'
    printf '        "name": "mac-audit",\n'
    printf '        "version": "%s",\n' "$(json_escape "$MAC_AUDIT_VERSION")"
    printf '        "informationUri": "https://github.com/mylesagnew/host-audit",\n'
    printf '        "rules": [\n'
    for i in "${!R_ID[@]}"; do
        sep=","
        [ "$i" -eq "$((n - 1))" ] && sep=""
        printf '          {"id":"%s","name":"%s","shortDescription":{"text":"%s"},"helpUri":"https://github.com/mylesagnew/host-audit","properties":{"severity":"%s","security-severity":"%s"}}%s\n' \
            "$(json_escape "${R_ID[$i]}")" "$(json_escape "${R_NAME[$i]}")" "$(json_escape "${R_REM[$i]}")" \
            "$(json_escape "${R_SEV[$i]}")" "$(sarif_security_severity "${R_SEV[$i]}")" "$sep"
    done
    printf '        ]\n      } },\n'
    printf '      "results": [\n'
    for i in "${!R_ID[@]}"; do
        sep=","
        [ "$i" -eq "$((n - 1))" ] && sep=""
        local supp=""
        [ "${R_IGN[$i]}" = true ] && supp=',"suppressions":[{"kind":"external"}]'
        printf '        {"ruleId":"%s","level":"%s","message":{"text":"%s"}%s}%s\n' \
            "$(json_escape "${R_ID[$i]}")" "$(sarif_level "${R_STATUS[$i]}")" \
            "$(json_escape "${R_MSG[$i]}")" "$supp" "$sep"
    done
    printf '      ]\n    }\n  ]\n}\n'
}

# webhook_payload: compact JSON with summary + WARN/FAIL findings ONLY.
#   Deliberately excludes evidence, remediation, public IP, ports, account names and file paths
#   to limit what leaves the host. hostname is included so the host is identifiable.
webhook_payload() {
    local i first=1
    printf '{"tool":{"name":"mac-audit","version":"%s"},"hostname":"%s","timestamp":"%s",' \
        "$(json_escape "$MAC_AUDIT_VERSION")" "$(json_escape "$(host_name)")" "$TIMESTAMP"
    printf '"summary":{"pass":%d,"warn":%d,"fail":%d,"not_applicable":%d},"findings":[' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$NA_COUNT"
    for i in "${!R_ID[@]}"; do
        case "${R_STATUS[$i]}" in WARN | FAIL) ;; *) continue ;; esac
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","status":"%s","severity":"%s","message":"%s"}' \
            "$(json_escape "${R_ID[$i]}")" "${R_STATUS[$i]}" \
            "$(json_escape "${R_SEV[$i]}")" "$(json_escape "${R_MSG[$i]}")"
        first=0
    done
    printf ']}'
}

# send_webhook URL: POST the payload. Honours --webhook-on fail. Logs to stderr;
# never affects the audit's stdout or exit code.
send_webhook() {
    local url="$1" code
    command -v curl >/dev/null 2>&1 || {
        echo "[webhook] curl not available; skipping" >&2
        return 0
    }
    if [ "$WEBHOOK_ON" = fail ] && [ "$FAIL_COUNT" -eq 0 ]; then
        echo "[webhook] no FAIL findings; skipping (--webhook-on fail)" >&2
        return 0
    fi
    # The URL often carries a secret token (Slack/Teams/n8n hooks). Hand it to
    # curl through a config file descriptor rather than argv so it does not show
    # up in `ps` output for other local users. valid_webhook_url
    # has already rejected quotes, backslashes and whitespace, so the config
    # line cannot be broken out of. --proto pins https even across redirects
    # (which curl does not follow without -L anyway).
    code=$(webhook_payload | curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
        --proto '=https' --proto-redir '=https' \
        -X POST -H 'content-type: application/json' --data-binary @- \
        -K <(printf 'url = "%s"\n' "$url") 2>/dev/null || true)
    case "$code" in
        2??) echo "[webhook] POST -> HTTP $code" >&2 ;;
        *) echo "[webhook] delivery failed (HTTP ${code:-000}); audit result unaffected" >&2 ;;
    esac
}

# status_rank STATUS -> 0 (PASS/NA, non-finding) | 1 (WARN) | 2 (FAIL)
status_rank() {
    case "$1" in
        FAIL) echo 2 ;;
        WARN) echo 1 ;;
        *) echo 0 ;;
    esac
}

# baseline_status FILE ID -> the recorded status of ID (empty if absent)
baseline_status() {
    grep -oE "\"id\":\"$2\",\"test\":\"[^\"]*\",\"status\":\"[A-Z]+\"" "$1" 2>/dev/null \
        | head -1 | sed -E 's/.*"status":"([A-Z]+)".*/\1/'
}

# baseline_ids FILE -> unique check ids present in the baseline
baseline_ids() {
    grep -oE '"id":"[a-z0-9-]+"' "$1" 2>/dev/null \
        | sed -E 's/"id":"([a-z0-9-]+)"/\1/' | sort -u
}

# compute_drift: fill DRIFT_REG/IMP/NEW/REM by comparing R_* to BASELINE_FILE.
#   Entry formats: REG/IMP "id|from|to", NEW "id", REM "id|from".
compute_drift() {
    DRIFT_REG=() DRIFT_IMP=() DRIFT_NEW=() DRIFT_REM=()
    local i id cur base rc rb bid
    for i in "${!R_ID[@]}"; do
        id=${R_ID[$i]}
        cur=${R_STATUS[$i]}
        base=$(baseline_status "$BASELINE_FILE" "$id")
        if [ -z "$base" ]; then
            DRIFT_NEW+=("$id")
            continue
        fi
        rc=$(status_rank "$cur")
        rb=$(status_rank "$base")
        if [ "$rc" -gt "$rb" ]; then
            DRIFT_REG+=("$id|$base|$cur")
        elif [ "$rc" -lt "$rb" ]; then
            DRIFT_IMP+=("$id|$base|$cur")
        fi
    done
    while IFS= read -r bid; do
        [ -z "$bid" ] && continue
        in_list "$bid" "${R_ID[*]}" || DRIFT_REM+=("$bid|$(baseline_status "$BASELINE_FILE" "$bid")")
    done < <(baseline_ids "$BASELINE_FILE")
}

# drift_json: the "drift" object value (regressed/improved/new/removed).
drift_json() {
    local e id from to first
    printf '{ "baseline": "%s", "regressed": [' "$(json_escape "$BASELINE_FILE")"
    first=1
    for e in ${DRIFT_REG[@]+"${DRIFT_REG[@]}"}; do
        id=${e%%|*} from=${e#*|} from=${from%%|*} to=${e##*|}
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","from":"%s","to":"%s"}' "$id" "$from" "$to"
        first=0
    done
    printf '], "improved": ['
    first=1
    for e in ${DRIFT_IMP[@]+"${DRIFT_IMP[@]}"}; do
        id=${e%%|*} from=${e#*|} from=${from%%|*} to=${e##*|}
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","from":"%s","to":"%s"}' "$id" "$from" "$to"
        first=0
    done
    printf '], "new": %s, "removed": [' \
        "$(json_array_from_list "${DRIFT_NEW[*]+${DRIFT_NEW[*]}}")"
    first=1
    for e in ${DRIFT_REM[@]+"${DRIFT_REM[@]}"}; do
        id=${e%%|*} from=${e##*|}
        [ "$first" -eq 1 ] || printf ','
        printf '{"id":"%s","from":"%s"}' "$id" "$from"
        first=0
    done
    printf '] }'
}

# say_drift: human console drift summary (text mode).
say_drift() {
    local e
    say "${BOLD}Drift vs baseline${NC} ${GRAY}($BASELINE_FILE)${NC}: ${RED}regressed=${#DRIFT_REG[@]}${NC} ${GREEN}improved=${#DRIFT_IMP[@]}${NC} new=${#DRIFT_NEW[@]} removed=${#DRIFT_REM[@]}"
    for e in ${DRIFT_REG[@]+"${DRIFT_REG[@]}"}; do
        say "  ${RED}▲${NC} ${e%%|*}: ${e#*|}"
    done
    for e in ${DRIFT_IMP[@]+"${DRIFT_IMP[@]}"}; do
        say "  ${GREEN}▼${NC} ${e%%|*}: ${e#*|}"
    done
}

# ===========================================================================
# Live probes: thin wrappers that read host state and hand it to the pure
# evaluators above. Every probe tolerates a missing tool (empty output).
# ===========================================================================

SOCKETFILTERFW=/usr/libexec/ApplicationFirewall/socketfilterfw

# pref_value DOMAIN KEY -> value from a configuration profile (managed
#   preferences) if one sets it, otherwise from /Library/Preferences. Returns 1
#   when neither has the key. Managed values win, as they do in macOS.
pref_value() {
    local d="$1" k="$2" p v
    for p in "/Library/Managed Preferences/$d" "/Library/Preferences/$d"; do
        [ -f "$p.plist" ] || continue
        if v=$(defaults read "$p" "$k" 2>/dev/null); then
            printf '%s' "$v"
            return 0
        fi
    done
    return 1
}

# firewall_state -> 0/1/2 or empty
firewall_state() {
    local out re='State = ([0-9])'
    out=$("$SOCKETFILTERFW" --getglobalstate 2>/dev/null)
    [[ "$out" =~ $re ]] && printf '%s' "${BASH_REMATCH[1]}"
}

# sshd_get KEY -> effective lower-case value. With root, from `sshd -T`
#   (SSHD_EFFECTIVE, gathered once). Without, from the files: drop-ins first
#   (macOS puts `Include /etc/ssh/sshd_config.d/*` at the top of sshd_config),
#   first value wins, stopping at the first Match block. Falls back to the
#   OpenSSH default passed as $2.
sshd_get() {
    local key="$1" def="$2" f line k v
    if [ -n "${SSHD_EFFECTIVE:-}" ]; then
        v=$(printf '%s\n' "$SSHD_EFFECTIVE" | awk -v k="$key" 'tolower($1)==k {print tolower($2); exit}')
        printf '%s' "${v:-$def}"
        return
    fi
    for f in /etc/ssh/sshd_config.d/* /etc/ssh/sshd_config; do
        if [ ! -f "$f" ] || [ ! -r "$f" ]; then continue; fi
        while IFS= read -r line || [ -n "$line" ]; do
            line=${line%%#*}
            k="" v=""
            read -r k v _ <<<"$line"
            [ -n "$v" ] || continue
            k=$(printf '%s' "$k" | tr '[:upper:]' '[:lower:]')
            [ "$k" = match ] && break
            if [ "$k" = "$key" ]; then
                printf '%s' "$v" | tr '[:upper:]' '[:lower:]'
                return
            fi
        done <"$f"
    done
    printf '%s' "$def"
}

# update_age_days -> whole days since the last successful background update
#   check, or empty if none is recorded.
update_age_days() {
    local last epoch now
    last=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate LastSuccessfulDate 2>/dev/null) || return 0
    epoch=$(date -j -f '%Y-%m-%d %H:%M:%S %z' "$last" +%s 2>/dev/null) || return 0
    now=$(date +%s)
    printf '%s' $(((now - epoch) / 86400))
}

# launchd_program PLIST -> the program path, or empty when not determinable
launchd_program() {
    local p
    p=$(plutil -extract Program raw -o - "$1" 2>/dev/null) && [ -n "$p" ] && {
        printf '%s' "$p"
        return
    }
    plutil -extract ProgramArguments.0 raw -o - "$1" 2>/dev/null
}

# scan_launchd -> "TOTAL|BAD|ADHOC|MISSING|UNVERIFIED|LIST"
#   Third-party items only: Apple's own live under SIP-protected /System.
scan_launchd() {
    local f prog out total=0 bad=0 adhoc=0 missing=0 unver=0 list="" name
    for f in /Library/LaunchDaemons/*.plist /Library/LaunchAgents/*.plist; do
        [ -e "$f" ] || continue
        total=$((total + 1))
        name=${f##*/}
        if [ ! -r "$f" ]; then
            unver=$((unver + 1))
            list="$list $name(unreadable)"
            continue
        fi
        prog=$(launchd_program "$f")
        if [ -z "$prog" ]; then
            unver=$((unver + 1))
            list="$list $name(no-program)"
            continue
        fi
        if [ ! -e "$prog" ]; then
            missing=$((missing + 1))
            list="$list $name(missing)"
            continue
        fi
        if out=$(codesign --verify --strict -- "$prog" 2>&1); then
            if grep -q 'Signature=adhoc' <<<"$(codesign -dv -- "$prog" 2>&1)"; then
                adhoc=$((adhoc + 1))
                list="$list $name(adhoc)"
            fi
        else
            case "$out" in
                *"Permission denied"* | *"Operation not permitted"*)
                    unver=$((unver + 1))
                    list="$list $name(unreadable)"
                    ;;
                *)
                    bad=$((bad + 1))
                    list="$list $name(unsigned)"
                    ;;
            esac
        fi
    done
    printf '%s|%s|%s|%s|%s|%s\n' "$total" "$bad" "$adhoc" "$missing" "$unver" "$list"
}

# ===========================================================================
# Remediation (allowlisted, FAIL only, dry run by default, root to apply).
# Every fix re-reads the setting afterwards and reports a mismatch.
# ===========================================================================

# remediation_for ID -> "description|function"
remediation_for() {
    case "$1" in
        firewall) echo "Turn on the application firewall (signed built-in services such as sshd stay allowed)|fix_firewall" ;;
        gatekeeper) echo "Re-enable Gatekeeper assessments|fix_gatekeeper" ;;
        guest-account) echo "Disable the guest account|fix_guest_account" ;;
        auto-login) echo "Turn off automatic login and remove /etc/kcpassword|fix_auto_login" ;;
        *) echo "" ;;
    esac
}

# remediation_blocker ID -> reason to refuse (empty = go ahead)
remediation_blocker() {
    case "$1" in
        firewall)
            if [ -f "/Library/Managed Preferences/com.apple.security.firewall.plist" ]; then
                echo "the firewall is managed by a configuration profile; change it in your MDM"
            elif [ "${REMOTE_LOGIN:-false}" = true ] \
                && ! grep -q 'built-in signed software ENABLED' <<<"$("$SOCKETFILTERFW" --getallowsigned 2>/dev/null)"; then
                # Without the built-in allowance the firewall would block sshd.
                echo "Remote Login is on and built-in signed software is not auto-allowed; refusing to risk a lock-out"
            fi
            ;;
        gatekeeper)
            [ -f "/Library/Managed Preferences/com.apple.systempolicy.control.plist" ] \
                && echo "Gatekeeper is managed by a configuration profile; change it in your MDM"
            ;;
        guest-account | auto-login)
            [ -f "/Library/Managed Preferences/com.apple.loginwindow.plist" ] \
                && echo "login window settings are managed by a configuration profile; change them in your MDM"
            ;;
    esac
}

fix_firewall() {
    "$SOCKETFILTERFW" --setglobalstate on >/dev/null 2>&1
    case "$(firewall_state)" in 1 | 2) return 0 ;; esac
    echo "[remediation] firewall still off after the change" >&2
    return 1
}

fix_gatekeeper() {
    spctl --global-enable >/dev/null 2>&1 || spctl --master-enable >/dev/null 2>&1
    grep -q 'assessments enabled' <<<"$(spctl --status 2>/dev/null)" && return 0
    echo "[remediation] Gatekeeper still disabled (newer macOS may require System Settings)" >&2
    return 1
}

fix_guest_account() {
    defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false
    sysadminctl -guestAccount off >/dev/null 2>&1
    [ "$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null)" = 0 ] && return 0
    echo "[remediation] guest account still enabled after the change" >&2
    return 1
}

fix_auto_login() {
    defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser >/dev/null 2>&1
    rm -f /etc/kcpassword
    if defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser >/dev/null 2>&1 || [ -e /etc/kcpassword ]; then
        echo "[remediation] automatic login still configured after the change" >&2
        return 1
    fi
    return 0
}

# run_remediation APPLY: iterate FAILed, allowlisted checks. Dry run prints the
# plan; apply (root only) executes it. Logs to stderr; never touches stdout.
run_remediation() {
    local apply="$1" i id plan desc cmd blocker n=0 mode
    if [ "$apply" = true ]; then mode='APPLY mode - modifying the system'; else mode='DRY-RUN - no changes will be made'; fi
    printf '\n[remediation] %s\n' "$mode" >&2
    if [ "$apply" = true ] && [ "$(id -u)" -ne 0 ]; then
        echo "[remediation] must run as root to apply; refusing" >&2
        return 1
    fi
    for i in ${R_ID[@]+"${!R_ID[@]}"}; do
        id=${R_ID[$i]}
        [ "${R_STATUS[$i]}" = FAIL ] || continue
        [ -n "$REMEDIATE_ONLY" ] && ! in_list "$id" "$REMEDIATE_ONLY" && continue
        plan=$(remediation_for "$id")
        [ -z "$plan" ] && continue
        desc=${plan%%|*}
        cmd=${plan#*|}
        n=$((n + 1))
        blocker=$(remediation_blocker "$id")
        if [ -n "$blocker" ]; then
            printf '[remediation] skipping %s: %s\n' "$id" "$blocker" >&2
            continue
        fi
        if [ "$apply" = true ]; then
            printf '[remediation] fixing %s: %s\n' "$id" "$desc" >&2
            # cmd comes only from the static allowlist in remediation_for.
            if "$cmd" >&2; then
                printf '[remediation] %s: verified\n' "$id" >&2
            else
                printf '[remediation] FAILED for %s\n' "$id" >&2
            fi
        else
            printf '[remediation] would fix %s: %s\n' "$id" "$desc" >&2
        fi
    done
    [ "$n" -eq 0 ] && echo "[remediation] nothing to remediate" >&2
    return 0
}

# ===========================================================================
# The audit: gather host state, record one result per check id.
# ===========================================================================
run_checks() {
    local out res st v a b c d e age names name sec other reported
    local listeners summary pubn pubcsv dynn admins nadmin lsum minlen tmp

    # --- Disk and boot protection -----------------------------------------
    print_header "Disk and Boot Protection"
    out=$(fdesetup status 2>/dev/null)
    report "$(eval_filevault "$out")" filevault "FileVault" "$(printf '%s' "$out" | head -1)"
    out=$(csrutil status 2>/dev/null)
    report "$(eval_sip "$out")" sip "System Integrity Protection" "$out"
    out=$(spctl --status 2>/dev/null)
    report "$(eval_gatekeeper "$out")" gatekeeper "Gatekeeper" "$out"

    # --- Network ------------------------------------------------------------
    print_header "Network"
    v=$(firewall_state)
    report "$(eval_firewall "$v")" firewall "Application Firewall" "State=${v:-unknown}"
    out=$("$SOCKETFILTERFW" --getstealthmode 2>/dev/null)
    report "$(eval_firewall_stealth "$out")" firewall-stealth "Firewall Stealth Mode" "$out"

    listeners=$(netstat -an -p tcp 2>/dev/null | netstat_listeners)
    REMOTE_LOGIN=false
    printf '%s\n' "$listeners" | listener_on 22 && REMOTE_LOGIN=true
    report "$(eval_listener "Remote Login (SSH)" "$REMOTE_LOGIN" "the Mac accepts SSH connections")" \
        remote-login "Remote Login" "port22=$REMOTE_LOGIN"

    if $REMOTE_LOGIN; then
        local unverified=true
        if [ "$(id -u)" -eq 0 ]; then
            SSHD_EFFECTIVE=$(sshd -T 2>/dev/null) && [ -n "$SSHD_EFFECTIVE" ] && unverified=false
        fi
        a=$(sshd_get permitrootlogin prohibit-password)
        res=$(eval_ssh_root_login "$a")
        $unverified && res=$(downgrade_unverified "$res")
        report "$res" ssh-root-login "SSH Root Login" "PermitRootLogin=$a"
        a=$(sshd_get passwordauthentication yes)
        b=$(sshd_get kbdinteractiveauthentication yes)
        c=$(sshd_get usepam no)
        res=$(eval_ssh_password "$a" "$b" "$c")
        $unverified && res=$(downgrade_unverified "$res")
        report "$res" ssh-password-auth "SSH Password Authentication" \
            "PasswordAuthentication=$a KbdInteractiveAuthentication=$b UsePAM=$c"
    else
        check_security ssh-root-login "SSH Root Login" NA "Remote Login is off"
        check_security ssh-password-auth "SSH Password Authentication" NA "Remote Login is off"
    fi

    v=false
    printf '%s\n' "$listeners" | listener_on 5900 && v=true
    report "$(eval_listener "Screen Sharing / Remote Management" "$v" "port 5900 is reachable from the network")" \
        screen-sharing "Screen Sharing" "port5900=$v"
    v=false
    printf '%s\n' "$listeners" | listener_on 445 && v=true
    report "$(eval_listener "File Sharing (SMB)" "$v" "port 445 is reachable from the network")" \
        file-sharing "File Sharing" "port445=$v"

    summary=$(printf '%s\n' "$listeners" | ports_summary)
    pubn=${summary%%|*}
    tmp=${summary#*|}
    pubcsv=${tmp%%|*}
    dynn=${summary##*|}
    report_threshold port-security "Port Security" "$pubn" "$PUBLIC_PORTS_WARN" "$PUBLIC_PORTS_FAIL" \
        "public=${pubcsv:-none} dynamic_range_listeners=$dynn" \
        "$pubn network-reachable TCP port(s) below 49152${pubcsv:+: $pubcsv}" \
        "$pubn network-reachable TCP ports: $pubcsv - review which need to be open" \
        "$pubn network-reachable TCP ports: $pubcsv - too many exposed services"

    # --- Updates ------------------------------------------------------------
    print_header "Updates"
    a=$(pref_value com.apple.SoftwareUpdate AutomaticCheckEnabled)
    b=$(pref_value com.apple.SoftwareUpdate AutomaticDownload)
    c=$(pref_value com.apple.SoftwareUpdate CriticalUpdateInstall)
    d=$(pref_value com.apple.SoftwareUpdate ConfigDataInstall)
    e=$(pref_value com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates)
    report "$(eval_auto_updates "$a" "$b" "$c" "$d" "$e")" auto-updates "Automatic Updates" \
        "AutomaticCheckEnabled=${a:-default} AutomaticDownload=${b:-default} CriticalUpdateInstall=${c:-default} ConfigDataInstall=${d:-default} AutomaticallyInstallMacOSUpdates=${e:-default}"

    age=$(update_age_days)
    names=$(plutil -extract RecommendedUpdates json -o - /Library/Preferences/com.apple.SoftwareUpdate.plist 2>/dev/null \
        | grep -oE '"Display Name" *: *"[^"]*"' | sed -E 's/.*: *"([^"]*)"/\1/')
    sec=0 other=0
    while IFS= read -r name; do
        [ -z "$name" ] && continue
        if is_security_update "$name"; then sec=$((sec + 1)); else other=$((other + 1)); fi
    done <<<"$names"
    reported=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate LastRecommendedUpdatesAvailable 2>/dev/null)
    report "$(eval_system_updates "$sec" "$other" "$age" "$reported")" system-updates "System Updates" \
        "security=$sec other=$other last_check_days=${age:-never} reported=${reported:-0} items=$(printf '%s' "$names" | tr '\n' ';')"

    v=$(sw_vers -productVersion 2>/dev/null)
    report "$(eval_os_version "${v%%.*}" "$MIN_MACOS_MAJOR")" os-version "macOS Version" "productVersion=${v:-unknown}"

    # --- Accounts and login -------------------------------------------------
    print_header "Accounts and Login"
    v=$(pref_value com.apple.loginwindow GuestEnabled)
    report "$(eval_guest "$v")" guest-account "Guest Account" "GuestEnabled=${v:-unset}"
    a=$(pref_value com.apple.loginwindow autoLoginUser)
    b=false
    [ -e /etc/kcpassword ] && b=true
    report "$(eval_auto_login "$a" "$b")" auto-login "Automatic Login" "autoLoginUser=${a:-unset} kcpassword=$b"

    if [ "$(id -u)" -ne 0 ]; then
        out=$(sysadminctl -screenLock status 2>&1)
    elif [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        out=$(sudo -u "$SUDO_USER" sysadminctl -screenLock status 2>&1)
    else
        out=""
    fi
    if [ -z "$out" ]; then
        check_security screen-lock "Screen Lock" NA "Running as root without a console user (run via sudo from the user's session)"
    else
        report "$(eval_screen_lock "$out")" screen-lock "Screen Lock" \
            "$(printf '%s' "$out" | grep -oE 'screenLock .*' | head -1)"
    fi

    admins=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership://')
    admins=$(for a in $admins; do [ "$a" = root ] || printf '%s ' "$a"; done)
    admins=${admins% }
    if [ -n "$admins" ]; then nadmin=$(printf '%s\n' "$admins" | tr ' ' '\n' | grep -c .); else nadmin=""; fi
    report_threshold admin-users "Administrator Accounts" "$nadmin" "$ADMINS_WARN" "$ADMINS_FAIL" \
        "admins=${admins:-none}" \
        "$nadmin administrator account(s): $admins" \
        "$nadmin administrator accounts: $admins - review who needs admin" \
        "$nadmin administrator accounts: $admins - too many administrators"

    minlen=$(pwpolicy -getaccountpolicies 2>/dev/null | password_min_length)
    report "$(eval_password_policy "$minlen")" password-policy "Password Policy" "minLength=${minlen:-none}"

    out=$(profiles status -type enrollment 2>/dev/null)
    report "$(eval_mdm "$out")" mdm-enrollment "MDM Enrollment" "$(printf '%s' "$out" | tr '\n' ';')"

    # --- Software -----------------------------------------------------------
    print_header "Software"
    lsum=$(scan_launchd)
    IFS='|' read -r a b c d e tmp <<<"$lsum"
    report "$(eval_launchd "$a" "$b" "$c" "$d" "$e" "$tmp")" launchd-unsigned "Launch Daemons and Agents" \
        "total=$a unsigned=$b adhoc=$c missing=$d unverified=$e"

    if [ -r /etc/sudoers ]; then
        out=$(grep -lE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null)
        v=$(grep -hE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -c .)
        report "$(eval_sudo_nopasswd "$v" " $(printf '%s' "$out" | tr '\n' ' ')")" sudo-nopasswd "Sudo NOPASSWD" \
            "rules=$v files=$(printf '%s' "$out" | tr '\n' ' ')"
    else
        check_security sudo-nopasswd "Sudo NOPASSWD" NA "Cannot read /etc/sudoers (run as root)"
    fi

    # --- Resources ----------------------------------------------------------
    print_header "Resources"
    v=$(df -Pk /System/Volumes/Data 2>/dev/null | awk 'NR==2 {sub(/%/,"",$5); print $5}')
    [ -z "$v" ] && v=$(df -Pk / 2>/dev/null | awk 'NR==2 {sub(/%/,"",$5); print $5}')
    report_threshold disk-usage "Disk Usage" "$v" "$DISK_WARN" "$DISK_FAIL" "used_pct=$v" \
        "Data volume ${v}% used" "Data volume ${v}% used" "Data volume ${v}% used - nearly full"
    v=$(memory_pressure -Q 2>/dev/null | awk -F': ' '/free percentage/ {sub(/%/,"",$2); print 100-$2}')
    report_threshold memory-usage "Memory Usage" "$v" "$MEM_WARN" "$MEM_FAIL" "used_pct=$v" \
        "Memory ${v}% used" "Memory ${v}% used" "Memory ${v}% used - under heavy pressure"
    v=$(top -l 2 -n 0 -s 1 2>/dev/null | awk '/CPU usage/ {for (i=1;i<=NF;i++) if ($i ~ /idle/) {x=$(i-1)}} END {if (x != "") {sub(/%/,"",x); printf "%d", 100-x+0.5}}')
    report_threshold cpu-usage "CPU Usage" "$v" "$CPU_WARN" "$CPU_FAIL" "used_pct=$v" \
        "CPU ${v}% used" "CPU ${v}% used" "CPU ${v}% used - sustained high load"
}

usage() {
    cat <<'USAGE'
mac-audit - security and health audit for a single macOS host

Usage: mac-audit.sh [options]        (sudo for the complete audit)

Runs read-only checks (FileVault, SIP, Gatekeeper, firewall, updates, sharing,
login, launch daemons, ...) and prints PASS/WARN/FAIL/N/A results. Makes no
network calls and changes nothing unless you ask (--public-ip, --webhook,
--remediate-apply).

Output (pick one; default is coloured text):
  --json              Single JSON document (schema: shared/schema/host-audit.schema.json)
  --jsonl             One JSON object per result line (SIEM / log pipelines)
  --sarif             SARIF 2.1.0 (GitHub code scanning)
  --markdown, --md    Markdown report
  --html              Self-contained HTML report (no external assets)

Report file:
  -o, --output FILE   Write the text report to FILE
                      (default: ./mac-audit-report-<timestamp>.txt, mode 0600).
                      Refuses symlinks, existing files, unsafe parent dirs.
  --no-report         Do not write a report file (stdout only)

CI/CD gating:
  --strict            Exit 1 on WARN as well as FAIL
  --ignore ID[,ID]    Keep these checks in the output but out of the exit code
  --fail-on ID[,ID]   Exit 1 if these checks are WARN or FAIL, even without --strict
  --baseline FILE     Compare with a previous --json/--jsonl run and report drift
  --fail-on-drift     Exit 1 if any check got worse than the baseline
  --policy FILE       Threshold overrides (KEY=INTEGER); see config/roles/
  --list-checks       Print every check id with its severity, then exit

Opt-in side effects:
  --public-ip         Look up the public IP via api.ipify.org (one HTTPS call)
  --no-public-ip      Do not look it up (the default)
  --webhook URL       POST a minimal summary (WARN/FAIL only) to an https:// URL.
                      Prefer MAC_AUDIT_WEBHOOK_URL in the environment so a
                      token in the URL stays out of shell history and `ps`.
  --webhook-on WHEN   'always' (default) or 'fail' (only when there are FAILs)
  --remediate         Print the fix plan for FAILed checks (DRY-RUN, no changes)
  --remediate-apply   Apply the allowlisted fixes (root only; modifies the host)
  --remediate-only ID[,ID]  Limit remediation to these check ids

  -V, --version       Print the version and exit
  -h, --help          Show this help and exit

Environment:
  MAC_AUDIT_WEBHOOK_URL  Webhook URL (used when --webhook is not given)
  NO_COLOR               Disable coloured output

Exit codes:
  0  no FAIL findings (WARN allowed unless --strict)
  1  FAIL findings (or WARN with --strict / --fail-on, or drift with --fail-on-drift)
  2  usage or configuration error (nothing was audited)

Examples:
  sudo ./mac-audit.sh
  sudo ./mac-audit.sh --json --strict --no-report > audit.json
  sudo ./mac-audit.sh --json --baseline baseline.json --fail-on-drift
  sudo ./mac-audit.sh --policy /etc/mac-audit.conf --ignore mdm-enrollment
USAGE
}

# list_checks: id, severity and remediation for every check (pure).
list_checks() {
    local id meta
    printf '%-20s %-9s %s\n' "ID" "SEVERITY" "REMEDIATION"
    for id in $KNOWN_IDS; do
        meta=$(meta_for "$id")
        printf '%-20s %-9s %s\n' "$id" "${meta%%|*}" "${meta#*|}"
    done
}

# run_as_label USER SUDO_USER -> "alice", "root" or "root (via sudo from alice)"
run_as_label() {
    if [ -n "$2" ] && [ "$2" != "$1" ]; then
        printf '%s (via sudo from %s)' "$1" "$2"
    else
        printf '%s' "$1"
    fi
}

# need_arg OPTION REMAINING_COUNT: exit 2 when an option lacks its argument.
need_arg() {
    [ "$2" -gt 1 ] || {
        echo "error: $1 needs an argument" >&2
        exit 2
    }
}

# ===========================================================================
# main: all host access and side effects live here, so the file can be sourced
# (e.g. by the test suite) to reach the pure evaluators without running an audit.
# ===========================================================================
main() {
    set -uo pipefail
    umask 077

    # Harden the execution environment BEFORE running any command. Under sudo
    # a poisoned PATH/IFS could otherwise run an attacker's binary as root.
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    IFS=$' \t\n'
    # Every check parses command output; translated output would silently
    # break the parsers, so pin the C locale.
    export LC_ALL=C

    OUTPUT_MODE=text
    JSON_OUTPUT=false
    STRICT=false
    IGNORE_IDS="" FAILON_IDS=""
    BASELINE_FILE="" FAIL_ON_DRIFT=false
    DRIFT_REG=() DRIFT_IMP=() DRIFT_NEW=() DRIFT_REM=()
    WEBHOOK_URL="" WEBHOOK_ON="always"
    REMEDIATE=false REMEDIATE_APPLY=false REMEDIATE_ONLY=""
    PUBLIC_IP_LOOKUP=false
    PASS_COUNT=0 WARN_COUNT=0 FAIL_COUNT=0 NA_COUNT=0
    R_ID=() R_NAME=() R_STATUS=() R_SEV=() R_MSG=() R_REM=() R_IGN=() R_EVID=()
    TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
    REPORT_FILE="mac-audit-report-${TIMESTAMP}.txt"
    REPORT_SET=false WRITE_REPORT=true
    HOST_NAME=$(host_name)
    SSHD_EFFECTIVE="" REMOTE_LOGIN=false

    # Default thresholds (override with --policy FILE; see config/ examples)
    PUBLIC_PORTS_WARN=3 PUBLIC_PORTS_FAIL=5
    DISK_WARN=70 DISK_FAIL=90
    MEM_WARN=80 MEM_FAIL=95
    CPU_WARN=70 CPU_FAIL=90
    ADMINS_WARN=3 ADMINS_FAIL=5
    MIN_MACOS_MAJOR=15

    while [ $# -gt 0 ]; do
        case "$1" in
            --json) OUTPUT_MODE=json ;;
            --jsonl) OUTPUT_MODE=jsonl ;;
            --sarif) OUTPUT_MODE=sarif ;;
            --markdown | --md) OUTPUT_MODE=markdown ;;
            --html) OUTPUT_MODE=html ;;
            --strict) STRICT=true ;;
            --public-ip) PUBLIC_IP_LOOKUP=true ;;
            --no-public-ip) PUBLIC_IP_LOOKUP=false ;;
            --ignore)
                need_arg "$1" $#
                shift
                IGNORE_IDS="$IGNORE_IDS ${1//,/ }"
                ;;
            --fail-on)
                need_arg "$1" $#
                shift
                FAILON_IDS="$FAILON_IDS ${1//,/ }"
                ;;
            --baseline)
                need_arg "$1" $#
                shift
                BASELINE_FILE="$1"
                ;;
            --fail-on-drift) FAIL_ON_DRIFT=true ;;
            --webhook)
                need_arg "$1" $#
                shift
                WEBHOOK_URL="$1"
                ;;
            --webhook-on)
                shift
                case "${1:-}" in
                    always | fail) WEBHOOK_ON="$1" ;;
                    *)
                        echo "error: --webhook-on must be 'always' or 'fail'" >&2
                        exit 2
                        ;;
                esac
                ;;
            --remediate) REMEDIATE=true ;;
            --remediate-apply) REMEDIATE=true REMEDIATE_APPLY=true ;;
            --remediate-only)
                need_arg "$1" $#
                shift
                REMEDIATE=true
                REMEDIATE_ONLY="$REMEDIATE_ONLY ${1//,/ }"
                ;;
            --policy)
                need_arg "$1" $#
                shift
                load_policy "$1"
                ;;
            -o | --output)
                need_arg "$1" $#
                shift
                REPORT_FILE="$1"
                REPORT_SET=true
                ;;
            --no-report) WRITE_REPORT=false ;;
            --list-checks)
                list_checks
                exit 0
                ;;
            -V | --version)
                echo "mac-audit $MAC_AUDIT_VERSION ($MAC_AUDIT_COMMIT)"
                exit 0
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                echo "error: unknown option '$1'" >&2
                usage >&2
                exit 2
                ;;
        esac
        shift
    done

    # Validate everything up front (exit 2) so a bad invocation never half-runs.
    local bad
    if bad=$(validate_ids "$IGNORE_IDS $FAILON_IDS" "$KNOWN_IDS"); then :; else
        echo "error: unknown check id '$bad' (see --list-checks)" >&2
        exit 2
    fi
    if bad=$(validate_ids "$REMEDIATE_ONLY" "$REMEDIABLE_IDS"); then :; else
        echo "error: '$bad' has no auto-remediation (supported: $REMEDIABLE_IDS)" >&2
        exit 2
    fi
    check_policy_order || exit 2
    if [ -n "$BASELINE_FILE" ]; then
        check_trusted_file "$BASELINE_FILE" "baseline file" || exit 2
    fi
    if $FAIL_ON_DRIFT && [ -z "$BASELINE_FILE" ]; then
        echo "error: --fail-on-drift requires --baseline FILE" >&2
        exit 2
    fi
    [ -z "$WEBHOOK_URL" ] && WEBHOOK_URL="${MAC_AUDIT_WEBHOOK_URL:-}"
    if [ -n "$WEBHOOK_URL" ] && ! valid_webhook_url "$WEBHOOK_URL"; then
        echo "error: webhook URL must be https:// with no spaces, quotes or backslashes" >&2
        exit 2
    fi
    if $REMEDIATE_APPLY && [ "$(id -u)" -ne 0 ]; then
        echo "error: --remediate-apply must run as root (use --remediate for a dry run)" >&2
        exit 2
    fi
    if ! $WRITE_REPORT && $REPORT_SET; then
        echo "error: --no-report and --output are mutually exclusive" >&2
        exit 2
    fi
    if [ "$(uname -s)" != Darwin ]; then
        echo "error: mac-audit runs on macOS only (use vps-audit on Linux)" >&2
        exit 2
    fi

    [ "$OUTPUT_MODE" = text ] || JSON_OUTPUT=true

    # Colours: only on a TTY, in text mode, and when NO_COLOR is unset.
    if [ -t 1 ] && ! $JSON_OUTPUT && [ -z "${NO_COLOR:-}" ]; then
        GREEN=$'\033[0;32m' RED=$'\033[0;31m' YELLOW=$'\033[1;33m'
        GRAY=$'\033[0;90m' BLUE=$'\033[0;34m' BOLD=$'\033[1m' NC=$'\033[0m'
    else
        GREEN='' RED='' YELLOW='' GRAY='' BLUE='' BOLD='' NC=''
    fi

    if [ "$(id -u)" -ne 0 ] && ! $JSON_OUTPUT; then
        echo "warning: not running as root - SSH and sudoers checks will be incomplete or N/A" >&2
    fi

    say "${BLUE}${BOLD}macOS Security Audit Tool${NC}"
    say "${GRAY}https://github.com/mylesagnew/host-audit${NC}"
    say "${GRAY}Starting audit at $(date)${NC}"

    if $WRITE_REPORT; then
        safe_open_report "$REPORT_FILE"
    else
        exec 3>/dev/null
    fi
    {
        echo "macOS Security Audit Tool"
        echo "https://github.com/mylesagnew/host-audit"
        echo "Starting audit at $(date)"
        echo "================================"
    } >&3

    # --- System information ---------------------------------------------------
    print_header "System Information"
    local os_ver os_build boot days mem_gb public_ip
    os_ver=$(sw_vers -productVersion 2>/dev/null)
    os_build=$(sw_vers -buildVersion 2>/dev/null)
    boot=$(sysctl -n kern.boottime 2>/dev/null | sed -E 's/^\{ sec = ([0-9]+).*/\1/')
    days=""
    [[ "$boot" =~ ^[0-9]+$ ]] && days=$((($(date +%s) - boot) / 86400))
    mem_gb=$(sysctl -n hw.memsize 2>/dev/null | awk '{printf "%d GB", $1/1073741824}')
    if $PUBLIC_IP_LOOKUP; then
        public_ip=$(curl -s --max-time 5 --proto '=https' https://api.ipify.org 2>/dev/null || echo unavailable)
    else
        public_ip="not checked (pass --public-ip to enable)"
    fi
    print_info "Hostname" "$(host_name)"
    print_info "macOS" "${os_ver:-unknown} (${os_build:-unknown})"
    print_info "Kernel" "$(uname -r)"
    print_info "Model" "$(sysctl -n hw.model 2>/dev/null)"
    print_info "CPU" "$(sysctl -n machdep.cpu.brand_string 2>/dev/null) ($(sysctl -n hw.ncpu 2>/dev/null) cores)"
    print_info "Memory" "$mem_gb"
    print_info "Uptime" "${days:-unknown} day(s)"
    print_info "Public IP" "$public_ip"
    print_info "Running as" "$(run_as_label "$(id -un)" "${SUDO_USER:-}")"

    run_checks

    {
        echo ""
        echo "================================"
        echo "Summary: PASS=$PASS_COUNT WARN=$WARN_COUNT FAIL=$FAIL_COUNT NA=$NA_COUNT"
        echo "System: $(host_name) | macOS ${os_ver:-unknown} | $(uname -r)"
        echo "mac-audit $MAC_AUDIT_VERSION ($MAC_AUDIT_COMMIT)"
        echo "================================"
        echo "End of macOS Audit Report"
    } >&3
    exec 3>&-

    [ -n "$BASELINE_FILE" ] && compute_drift

    local exit_code
    exit_code=$(compute_exit_code)

    case "$OUTPUT_MODE" in
        json) emit_json "$exit_code" ;;
        jsonl) emit_jsonl ;;
        sarif) emit_sarif ;;
        markdown) emit_markdown ;;
        html) emit_html ;;
        *)
            say ""
            say "${BOLD}Summary:${NC} ${GREEN}PASS=$PASS_COUNT${NC} ${YELLOW}WARN=$WARN_COUNT${NC} ${RED}FAIL=$FAIL_COUNT${NC} ${GRAY}NA=$NA_COUNT${NC}"
            [ -n "$BASELINE_FILE" ] && say_drift
            if $WRITE_REPORT; then
                say "macOS audit complete. Full report saved to $REPORT_FILE"
            else
                say "macOS audit complete. (No report file written: --no-report)"
            fi
            ;;
    esac

    # Side channels (opt-in). These log to stderr and never change stdout.
    [ -n "$WEBHOOK_URL" ] && send_webhook "$WEBHOOK_URL"
    $REMEDIATE && run_remediation "$REMEDIATE_APPLY"

    exit "$exit_code"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
