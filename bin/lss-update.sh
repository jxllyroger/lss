#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/jxllyroger/lss"
RAW_VER_URL="https://https://githubusercontent.com/jxllyroger/lss/main/VERSION"
LOCAL_VER_FILE="$HOME/.config/linux-sec-suite/VERSION"
CACHE_REPO="$HOME/.local/share/lss-repo"

LOCAL_VER=$(cat "$LOCAL_VER_FILE" 2>/dev/null || echo "0.0.0")

# Bypass https://githubusercontent.com 5-min CDN cache by checking the live git repo
if [[ -d "$CACHE_REPO/.git" ]]; then
    git -C "$CACHE_REPO" fetch --depth 1 origin main >/dev/null 2>&1 || true
    git -C "$CACHE_REPO" reset --hard origin/main >/dev/null 2>&1 || true
else
    rm -rf "$CACHE_REPO"
    git clone --depth 1 "$REPO_URL" "$CACHE_REPO" >/dev/null 2>&1 || true
fi

if [[ -f "$CACHE_REPO/VERSION" ]]; then
    REMOTE_VER=$(tr -d '[:space:]' < "$CACHE_REPO/VERSION")
else
    REMOTE_VER=$(curl -fsSL "$RAW_VER_URL" 2>/dev/null | tr -d '[:space:]' || echo "")
fi

if [[ -z "$REMOTE_VER" ]]; then
    echo "ERROR: Unable to reach GitHub to check version."
    exit 1
fi

MODE="${1:---check}"

if [[ "$MODE" == "--check" ]]; then
    if [[ "$LOCAL_VER" == "$REMOTE_VER" ]]; then
        echo "UP_TO_DATE ($LOCAL_VER)"
    else
        echo "UPDATE_AVAILABLE ($LOCAL_VER -> $REMOTE_VER)"
    fi
    exit 0
fi

if [[ "$MODE" == "--apply" ]]; then
    if sudo -n true 2>/dev/null; then
        sudo "$CACHE_REPO/install.sh"
    else
        x-terminal-emulator -e bash -c "sudo \"$CACHE_REPO/install.sh\"; echo \"\"; read -rp \"Done. Press Enter to close...\""
    fi
    pkill -f trayalerts.py 2>/dev/null || true
    nohup "$HOME/.local/bin/trayalerts.py" </dev/null >/dev/null 2>&1 &
    notify-send -u normal "Linux Security Suite" "Updated to version $REMOTE_VER" 2>/dev/null || true
    echo "UPDATED to $REMOTE_VER"
fi
