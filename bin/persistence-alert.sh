#!/usr/bin/env bash
set -euo pipefail

LOG="$HOME/.local/state/dl-guard.log"
mkdir -p "$(dirname "$LOG")"

TARGETS=(
  "$HOME/.config/openbox/autostart"
  "$HOME/.config/autostart"
  "$HOME/.ssh/authorized_keys"
  "$HOME/.bashrc"
  "$HOME/.mozilla/extensions"
)

CHANGED=$(find "${TARGETS[@]}" -maxdepth 2 -mmin -0.2 2>/dev/null | paste -sd ", " -)
DETAIL="${CHANGED:-watched startup/SSH config files}"

echo "[$(date -Is)] ALERT PERSISTENCE Change detected in: $DETAIL" >> "$LOG"
