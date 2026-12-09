#!/usr/bin/env bash
set -euo pipefail

DL_DIR="$HOME/Downloads"
CACHE="$HOME/.local/state/dl-guard.sha256"
RULES="$HOME/.local/share/yara/combined.yarac"
LOG="$HOME/.local/state/dl-guard.log"
QUAR="$HOME/.local/share/dl-guard-quarantine"

mkdir -p "$(dirname "$CACHE")" "$QUAR" && chmod 700 "$QUAR"
touch "$CACHE" "$LOG"
if [[ -f "$RULES" && -n "$(find "$RULES" -mtime +14)" ]]; then notify-send -u normal "Download Guard: Stale Signatures" "YARA rules are over 14 days old. Run update-yara-rules.sh"; fi

find "$DL_DIR" -maxdepth 1 -type f ! -name "*.part" ! -name "*.crdownload" ! -name "*.tmp" | while IFS= read -r f; do
    sha=$(sha256sum "$f" | awk '{print $1}')-$(stat -c "%s:%Y" "$f")
    grep -Fq "$sha" "$CACHE" && continue
    echo "$sha  $f" >> "$CACHE"

    fname=$(basename "$f")
    mime=$(file -b --mime-type "$f")
    size_mb=$(( $(stat -c%s "$f") / 1048576 ))
    hits=$(yara -C -w "$RULES" "$f" 2>/dev/null || true)

    if [[ -z "$hits" && "$size_mb" -le 250 ]]; then
        case "$mime" in
            application/zip|application/x-tar|application/gzip|application/x-7z-compressed|application/x-xz)
                tmp=$(mktemp -d /tmp/dlguard.XXXXXX)
                unzip -q -o "$f" -d "$tmp" 2>/dev/null || tar -xf "$f" -C "$tmp" 2>/dev/null || 7z x -y -o"$tmp" "$f" >/dev/null 2>&1 || true
                hits=$(yara -C -w -r "$RULES" "$tmp" 2>/dev/null || true)
                rm -rf "$tmp"
                ;;
        esac
    fi

    if [[ -n "$hits" ]]; then
        chmod 000 "$f" 2>/dev/null || true
        mv "$f" "$QUAR/$(date +%Y%m%d_%H%M%S)_$fname"
        echo "[$(date -Is)] QUARANTINED YARA=($hits) FILE=$fname MIME=$mime" >> "$LOG"
        notify-send -u critical "Download Guard: Quarantined!" "$fname\n$hits"
    elif [[ "$mime" =~ executable|sharedlib|dosexec|msdownload|shellscript|x-sh ]]; then
        chmod -x "$f" 2>/dev/null || true
        echo "[$(date -Is)] WARN EXEC FILE=$fname MIME=$mime" >> "$LOG"
        notify-send -u normal "Download Guard: Executable" "$fname (-x stripped)"
    fi
done
