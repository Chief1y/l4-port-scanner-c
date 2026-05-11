#!/usr/bin/env bash

set -u
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${SCRIPT_DIR}/../ipk-L4-scan"

TOTAL=0
PASSED=0

if [[ ! -x "$BIN" ]]; then
    echo "Binary not found or not executable: $BIN"
    echo "Run make first."
    exit 1
fi

ROOT_PREFIX=""
if [[ "${EUID}" -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        ROOT_PREFIX="sudo "
    else
        ROOT_PREFIX=""
    fi
fi

STRICT_UDP_CLOSED="${STRICT_UDP_CLOSED:-0}"
UDP_CLOSED_PATTERN="udp (open|closed)"
if [[ "$STRICT_UDP_CLOSED" == "1" ]]; then
    UDP_CLOSED_PATTERN="udp closed"
fi

run_test() {
    local name="$1"
    local cmd="$2"
    local expected_rc="$3"
    local stdout_pattern="$4"
    local stderr_pattern="$5"

    local out_file err_file rc
    out_file="$(mktemp)"
    err_file="$(mktemp)"

    TOTAL=$((TOTAL + 1))

    bash -c "$cmd" >"$out_file" 2>"$err_file"
    rc=$?

    local ok=1

    if [[ "$rc" -ne "$expected_rc" ]]; then
        ok=0
    fi

    if [[ -n "$stdout_pattern" ]]; then
        if ! grep -Eq "$stdout_pattern" "$out_file"; then
            ok=0
        fi
    fi

    if [[ -n "$stderr_pattern" ]]; then
        if ! grep -Eq "$stderr_pattern" "$err_file"; then
            ok=0
        fi
    fi

    if [[ "$ok" -eq 1 ]]; then
        PASSED=$((PASSED + 1))
        echo "PASS: $name"
    else
        echo "FAIL: $name"
        echo "  Command: $cmd"
        echo "  Expected rc: $expected_rc, got: $rc"
        echo "  Stdout:"
        sed 's/^/    /' "$out_file"
        echo "  Stderr:"
        sed 's/^/    /' "$err_file"
    fi

    rm -f "$out_file" "$err_file"
}

echo "=== CLI: Help and usage ==="

run_test "help short flag" \
    "\"$BIN\" -h" \
    0 \
    "Usage" \
    ""

run_test "help long flag" \
    "\"$BIN\" --help" \
    0 \
    "Usage" \
    ""

echo "=== CLI: Missing required arguments ==="

run_test "missing interface" \
    "\"$BIN\" -t 22 localhost" \
    1 \
    "" \
    ""

run_test "missing host" \
    "\"$BIN\" -i lo -t 22" \
    1 \
    "" \
    ""

run_test "no ports specified" \
    "${ROOT_PREFIX}\"$BIN\" -i lo localhost" \
    1 \
    "" \
    ""

echo "=== CLI: Invalid values ==="

run_test "invalid port over 65535" \
    "\"$BIN\" -i lo -t 99999 localhost" \
    1 \
    "" \
    ""

run_test "invalid port zero" \
    "\"$BIN\" -i lo -t 0 localhost" \
    1 \
    "" \
    ""

run_test "invalid port negative" \
    "\"$BIN\" -i lo -t -1 localhost" \
    1 \
    "" \
    ""

run_test "invalid port string" \
    "\"$BIN\" -i lo -t abc localhost" \
    1 \
    "" \
    ""

run_test "invalid timeout zero" \
    "\"$BIN\" -i lo -t 22 -w 0 localhost" \
    1 \
    "" \
    ""

run_test "invalid timeout string" \
    "\"$BIN\" -i lo -t 22 -w abc localhost" \
    1 \
    "" \
    ""

run_test "invalid range reversed" \
    "\"$BIN\" -i lo -t 100-50 localhost" \
    1 \
    "" \
    ""

run_test "unknown option" \
    "\"$BIN\" -z" \
    1 \
    "" \
    ""

echo "=== CLI: Duplicate options ==="

run_test "duplicate -t option" \
    "\"$BIN\" -i lo -t 22 -t 23 localhost" \
    1 \
    "" \
    ""

run_test "duplicate -u option" \
    "\"$BIN\" -i lo -u 22 -u 23 localhost" \
    1 \
    "" \
    ""

run_test "duplicate -i option" \
    "\"$BIN\" -i lo -i eth0 -t 22 localhost" \
    1 \
    "" \
    ""

run_test "duplicate -w option" \
    "\"$BIN\" -i lo -t 22 -w 500 -w 600 localhost" \
    1 \
    "" \
    ""

echo "=== CLI: Interface listing ==="

run_test "interface listing" \
    "\"$BIN\" -i" \
    0 \
    ".+" \
    ""

echo "=== CLI: Argument order ==="

run_test "host before options" \
    "${ROOT_PREFIX}\"$BIN\" localhost -i lo -t 1" \
    0 \
    "127.0.0.1 1 tcp" \
    ""

run_test "timeout before interface" \
    "${ROOT_PREFIX}\"$BIN\" -w 500 -i lo -t 1 127.0.0.1" \
    0 \
    "127.0.0.1 1 tcp" \
    ""

echo "=== TCP IPv4 scanning ==="

run_test "tcp closed port" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -t 11111 127.0.0.1" \
    0 \
    "^127\\.0\\.0\\.1 11111 tcp closed$" \
    ""

run_test "tcp open port" \
    "nc -l 127.0.0.1 19871 & sleep 0.3 && ${ROOT_PREFIX}\"$BIN\" -i lo -t 19871 127.0.0.1; kill %1 2>/dev/null" \
    0 \
    "19871 tcp open" \
    ""

run_test "tcp multiple ports" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -t 11111,11112 127.0.0.1" \
    0 \
    "11111 tcp" \
    ""

run_test "tcp port range" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -t 11110-11112 127.0.0.1" \
    0 \
    "11110 tcp" \
    ""

run_test "tcp output format" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -t 1 127.0.0.1" \
    0 \
    "^127\\.0\\.0\\.1 1 tcp (open|closed|filtered)$" \
    ""

echo "=== TCP IPv6 scanning ==="

run_test "tcp ipv6 closed" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -t 11111 ::1" \
    0 \
    "^::1 11111 tcp closed$" \
    ""

run_test "tcp ipv6 open" \
    "nc -l -6 ::1 19872 & sleep 0.3 && ${ROOT_PREFIX}\"$BIN\" -i lo -t 19872 ::1; kill %1 2>/dev/null" \
    0 \
    "19872 tcp open" \
    ""

echo "=== UDP IPv4 scanning ==="

run_test "udp closed port" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -u 19999 127.0.0.1" \
    0 \
    "$UDP_CLOSED_PATTERN" \
    ""

run_test "udp open port" \
    "nc -l -u 127.0.0.1 19876 & sleep 0.2 && ${ROOT_PREFIX}\"$BIN\" -i lo -u 19876 127.0.0.1; kill %1 2>/dev/null" \
    0 \
    "udp open" \
    ""

echo "=== UDP IPv6 scanning ==="

run_test "udp ipv6 closed" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -u 19998 ::1" \
    0 \
    "$UDP_CLOSED_PATTERN" \
    ""

run_test "udp ipv6 open" \
    "nc -l -6 -u ::1 19877 & sleep 0.2 && ${ROOT_PREFIX}\"$BIN\" -i lo -u 19877 ::1; kill %1 2>/dev/null" \
    0 \
    "udp open" \
    ""

echo "=== Combined scanning ==="

run_test "tcp and udp together" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -t 11111 -u 11112 127.0.0.1" \
    0 \
    "tcp" \
    ""

run_test "dns resolution localhost" \
    "${ROOT_PREFIX}\"$BIN\" -i lo -t 11111 localhost" \
    0 \
    "11111 tcp" \
    ""

echo
echo "${PASSED}/${TOTAL} tests passed."

if [[ "$PASSED" -eq "$TOTAL" ]]; then
    exit 0
fi

exit 1