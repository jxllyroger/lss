#!/usr/bin/env bash
set -euo pipefail

USER_LOG="__HOME__/.local/state/dl-guard.log"
rkhunter --update >/dev/null 2>&1 || true

# --rwo outputs ONLY warnings (empty output = 100% clean)
WARNINGS=$(rkhunter --check --sk --rwo 2>/dev/null || true)

if [[ -n "$WARNINGS" ]]; then
    SUMMARY=$(echo "$WARNINGS" | tr '\n' ' ' | cut -c1-220)
    echo "[$(date -Is)] WARN RKHUNTER $SUMMARY (See /var/log/rkhunter.log)" >> "$USER_LOG"
    chown __USER__:__USER__ "$USER_LOG"
fi
