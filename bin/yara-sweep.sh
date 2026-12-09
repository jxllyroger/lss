#!/usr/bin/env bash
set -euo pipefail

RULES="$HOME/.local/share/yara/combined.yarac"
LOG="$HOME/.local/state/dl-guard.log"
QUAR="$HOME/.local/share/dl-guard-quarantine"

[[ -f "$RULES" ]] || exit 0
mkdir -p "$(dirname "$LOG")" "$QUAR"

find "$HOME" /tmp -xdev -mtime -7 -size -50M -type f \
    ! -path "$QUAR/*" \
    ! -path "$HOME/.*" \
    ! -name "*.yar" \
    ! -name "*.yara" \
    ! -name "*.yarac" 2>/dev/null | while IFS= read -r f; do
    hits=$(yara -C -w "$RULES" "$f" 2>/dev/null || true)
    if [[ -n "$hits" ]]; then
        echo "[$(date -Is)] ALERT YARA-SWEEP=($hits) FILE=$f" >> "$LOG"
        notify-send -u critical "YARA Weekly Sweep Hit!" "$f\n$hits" 2>/dev/null || true
    fi
done
