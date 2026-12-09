#!/usr/bin/env bash
LOG="$HOME/.local/state/dl-guard.log"
QUAR="$HOME/.local/share/dl-guard-quarantine"
YARA_DIR="$HOME/.local/share/yara"
LIST=$(mktemp)
trap 'rm -f "$LIST"' EXIT

find "$HOME" /tmp \
  \( -path "$QUAR" -o -path "$YARA_DIR" -o -path "$HOME/.cache" -o -path "*/.git/*" -o -path "*/node_modules/*" \) -prune \
  -o -type f -mtime -7 -size -25M -readable -print 2>/dev/null > "$LIST"

[[ ! -s "$LIST" ]] && exit 0

{
  yara -C "$YARA_DIR/combined.yarac" --scan-list "$LIST" 2>/dev/null
} | awk -v d="$(date -Is)" '{print "["d"] ALERT YARA-SWEEP=("$1" "$2") FILE="$2}' >> "$LOG"
