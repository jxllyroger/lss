#!/usr/bin/env bash
set -euo pipefail

USER_LOG="__HOME__/.local/state/dl-guard.log"
mkdir -p "$(dirname "$USER_LOG")"

# 1. Check for failed sudo or SSH authentication attempts in the last 2 minutes
AUTH_HITS=$(journalctl --since "2 minutes ago" -q 2>/dev/null \

    | grep -E "pam_unix\(sudo:auth\): authentication failure|Failed password for|Invalid user " || true)

if [[ -n "$AUTH_HITS" ]]; then
    COUNT=$(echo "$AUTH_HITS" | wc -l)
    SAMPLE=$(echo "$AUTH_HITS" | head -n 1 | sed 's/.*: //')
    echo "[$(date -Is)] ALERT AUTH $COUNT failed auth event(s): ${SAMPLE:0:120}" >> "$USER_LOG"
    chown __USER__:__USER__ "$USER_LOG"
fi

# 2. Check for UFW port-scan bursts (>= 15 blocked packets from a single IP in 2 minutes)
UFW_BURSTS=$(journalctl -k --since "2 minutes ago" -q 2>/dev/null \
    | grep "UFW BLOCK" \
    | sed -n 's/.*SRC=\([0-9a-fA-F.:]*\).*/\1/p' \

    | sort | uniq -c | awk '$1 >= 15 {print $2 " (" $1 " drops)"}' || true)

if [[ -n "$UFW_BURSTS" ]]; then
    SUMMARY=$(echo "$UFW_BURSTS" | tr '\n' ' ')
    echo "[$(date -Is)] WARN UFW-SCAN High block burst detected from: ${SUMMARY}" >> "$USER_LOG"
    chown __USER__:__USER__ "$USER_LOG"
fi
