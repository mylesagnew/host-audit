#!/usr/bin/env bats
# Parsers for macOS command output.

load helpers

setup() { load_script; }

NETSTAT='Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  10.0.0.5.61065         34.149.66.165.443      ESTABLISHED
tcp4       0      0  127.0.0.1.8021         *.*                    LISTEN
tcp6       0      0  ::1.8021               *.*                    LISTEN
tcp46      0      0  *.22                   *.*                    LISTEN
tcp4       0      0  *.22                   *.*                    LISTEN
tcp6       0      0  *.5000                 *.*                    LISTEN
tcp4       0      0  10.0.0.5.445           *.*                    LISTEN
tcp6       0      0  fe80::1%lo0.631        *.*                    LISTEN
tcp4       0      0  *.62078                *.*                    LISTEN
udp4       0      0  *.5353                 *.*'

@test "netstat_listeners keeps LISTEN sockets only and splits at the last dot" {
    run bash -c "source '$SCRIPT'; printf '%s\n' \"\$1\" | netstat_listeners" _ "$NETSTAT"
    [ "$status" -eq 0 ]
    [[ "$output" == *"127.0.0.1:8021"* ]]
    [[ "$output" == *"::1:8021"* ]]
    [[ "$output" == *"*:22"* ]]
    [[ "$output" == *"10.0.0.5:445"* ]]
    [[ "$output" != *"443"* ]]
    [[ "$output" != *"5353"* ]]
}

@test "classify_listen_addr" {
    [ "$(classify_listen_addr 127.0.0.1)" = loopback ]
    [ "$(classify_listen_addr 127.5.5.5)" = loopback ]
    [ "$(classify_listen_addr ::1)" = loopback ]
    [ "$(classify_listen_addr ::ffff:127.0.0.1)" = loopback ]
    [ "$(classify_listen_addr '*')" = public ]
    [ "$(classify_listen_addr 10.0.0.5)" = public ]
    [ "$(classify_listen_addr 'fe80::1%lo0')" = public ]
}

@test "ports_summary counts unique public ports and splits off the dynamic range" {
    res=$(printf '%s\n' "$NETSTAT" | netstat_listeners | ports_summary)
    # 22 (v4+v6 deduped), 445, 631, 5000 public; 8021 loopback; 62078 dynamic
    [ "$res" = "4|22,445,631,5000|1" ]
}

@test "ports_summary with no listeners" {
    [ "$(printf '' | ports_summary)" = "0||0" ]
}

@test "listener_on finds public listeners and ignores loopback ones" {
    printf '%s\n' "$NETSTAT" | netstat_listeners | listener_on 22
    printf '%s\n' "$NETSTAT" | netstat_listeners | listener_on 445
    if printf '%s\n' "$NETSTAT" | netstat_listeners | listener_on 8021; then false; fi
    ! printf '%s\n' "$NETSTAT" | netstat_listeners | listener_on 5900
}

@test "sshd_get reads the effective config when available" {
    SSHD_EFFECTIVE=$'port 22\npermitrootlogin no\npasswordauthentication yes'
    [ "$(sshd_get permitrootlogin prohibit-password)" = no ]
    [ "$(sshd_get passwordauthentication no)" = yes ]
    [ "$(sshd_get kbdinteractiveauthentication yes)" = yes ]
}
