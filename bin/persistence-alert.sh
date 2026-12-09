#!/usr/bin/env bash
set -euo pipefail

LOG="$HOME/.local/state/dl-guard.log"
mkdir -p "$(dirname "$LOG")"

echo "[$(date -Is)] ALERT PERSISTENCE Change detected in watched startup/SSH config files" >> "$LOG"
