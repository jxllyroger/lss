#!/usr/bin/env bash
set -euo pipefail

RULES="$HOME/.local/share/yara/combined.yarac"
LOG="$HOME/.local/state/dl-guard.log"
QUAR="$HOME/.local/share/dl-guard-quarantine"

[[ -f "$RULES" ]] || exit 0
mkdir -p "$(dirname "$LOG")" "$QUAR"

hits=$(find "$HOME" /tmp -xdev -mtime -7 -size -50M -type f ! -path "$QUAR/*" ! -path "$HOME/.*" ! -name "*.yar" ! -name "*.yara" ! -name "*.yarac" -print0 2>/dev/null | xargs -0 -r yara -C -w "$RULES" 2>/dev/null || true)

if [[ -n "$hits" ]]; then
    while IFS= read -r line; do
        echo "[$(date -Is)] ALERT YARA-SWEEP=($line)" >> "$LOG"
    done <<< "$hits"
    notify-send -u critical "YARA Weekly Sweep Hit!" "$hits" 2>/dev/null || true
fi
