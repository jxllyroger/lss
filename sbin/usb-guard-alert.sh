#!/usr/bin/env bash
set -euo pipefail

USER_LOG="__HOME__/.local/state/dl-guard.log"
DEVPATH="${1:-}"

[[ -z "$DEVPATH" || ! -d "/sys$DEVPATH" ]] && exit 0

SYS="/sys$DEVPATH"
while [[ "$SYS" != "/sys" && ! -f "$SYS/idVendor" ]]; do
    SYS="$(dirname "$SYS")"
done

VID=$(cat "$SYS/idVendor" 2>/dev/null || echo "????")
PID=$(cat "$SYS/idProduct" 2>/dev/null || echo "????")

# Optional: whitelist known trusted HID VID:PID pairs (e.g., 1234:5678)
# case "${VID}:${PID}" in
#     1234:5678) exit 0 ;;
# esac

# Deduplicate multi-interface devices within a 5-second window
LOCK="/tmp/usb-guard-${VID}-${PID}.lock"
if [[ -f "$LOCK" ]] && (( $(date +%s) - $(stat -c %Y "$LOCK") < 5 )); then
    exit 0
fi
touch "$LOCK"

MANUF=$(cat "$SYS/manufacturer" 2>/dev/null || echo "Unknown")
PROD=$(cat "$SYS/product" 2>/dev/null || echo "USB Device")

CLASS=$(cat "/sys${DEVPATH}/bInterfaceClass" 2>/dev/null || echo "")
KIND="Device"
[[ "$CLASS" == "08" ]] && KIND="Mass Storage"
[[ "$CLASS" == "03" ]] && KIND="HID Input"

mkdir -p "$(dirname "$USER_LOG")"
echo "[$(date -Is)] ALERT USB [$KIND] ${MANUF} ${PROD} (${VID}:${PID}) connected" >> "$USER_LOG"
chown __USER__:__USER__ "$USER_LOG"
