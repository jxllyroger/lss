#!/usr/bin/env bash
set -euo pipefail

USER_LOG="__HOME__/.local/state/dl-guard.log"
mkdir -p "$(dirname "$USER_LOG")"

if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || exit 0
    COUNT=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst ' || true)
    PKGS=$(apt-get -s upgrade 2>/dev/null | awk '/^Inst /{print $2}' | head -n 8 | tr '\n' ' ')
elif command -v dnf >/dev/null 2>&1; then
    LIST=$(dnf check-update -q 2>/dev/null | awk 'NF>=3 && !/^Obsoleting/ {print $1}' || true)
    COUNT=$(echo "$LIST" | sed '/^$/d' | wc -l)
    PKGS=$(echo "$LIST" | head -n 8 | tr '\n' ' ')
elif command -v checkupdates >/dev/null 2>&1; then
    LIST=$(checkupdates 2>/dev/null | awk '{print $1}' || true)
    COUNT=$(echo "$LIST" | sed '/^$/d' | wc -l)
    PKGS=$(echo "$LIST" | head -n 8 | tr '\n' ' ')
else
    exit 0
fi

if [[ "${COUNT:-0}" -gt 0 ]]; then
    echo "[$(date -Is)] WARN UPDATES $COUNT package update(s) available: ${PKGS}..." >> "$USER_LOG"
    chown __USER__:__USER__ "$USER_LOG"
fi

# Check for Linux Security Suite updates on GitHub
LSS_LOCAL=$(cat "__HOME__/.config/linux-sec-suite/VERSION" 2>/dev/null || echo "")
if [[ -n "$LSS_LOCAL" ]]; then
    LSS_REMOTE=$(curl -fsSL --max-time 10 "https://raw.githubusercontent.com/jxllyroger/lss/main/VERSION" 2>/dev/null | tr -d "[:space:]" || echo "")
    if [[ -n "$LSS_REMOTE" && "$LSS_LOCAL" != "$LSS_REMOTE" ]]; then
        if ! grep -Fq "LSS-UPDATE ($LSS_LOCAL -> $LSS_REMOTE)" "$USER_LOG" 2>/dev/null; then
            echo "[$(date -Is)] WARN LSS-UPDATE ($LSS_LOCAL -> $LSS_REMOTE) New Linux Security Suite release available" >> "$USER_LOG"
            chown __USER__:__USER__ "$USER_LOG"
        fi
    fi
fi
su - __USER__ -c "__HOME__/.local/bin/cve-check.sh --alert" >/dev/null 2>&1 || true
