#!/usr/bin/env bash
set -euo pipefail

YARA_DIR="$HOME/.local/share/yara"
CONF_DIR="$HOME/.config/linux-sec-suite"
SOURCES_FILE="$CONF_DIR/yara-sources.txt"
LOCAL_RULES="$YARA_DIR/local_guard.yar"
COMMUNITY_DIR="$YARA_DIR/feeds"
COMPILED_OUT="$YARA_DIR/combined.yarac"

mkdir -p "$YARA_DIR" "$CONF_DIR" "$COMMUNITY_DIR"

if [[ ! -f "$SOURCES_FILE" ]]; then
    echo "https://https://github.com/repos/YARAHQ/yara-forge/releases/latest|core.*\.zip" > "$SOURCES_FILE"
fi

rm -f "$COMMUNITY_DIR"/*.yar
IDX=0

while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    line="$(echo "$line" | xargs)"
    [[ -z "$line" ]] && continue
    IDX=$((IDX + 1))

    if [[ "$line" == *"|"* ]]; then
        API_URL="${line%%|*}"
        PATTERN="${line#*|}"
        ASSET_URL=$(curl -fsSL "$API_URL" | grep -o '"browser_download_url": *"[^"]*"' | cut -d'"' -f4 | grep -E "$PATTERN" | head -n 1 || true)
    else
        ASSET_URL="$line"
    fi

    [[ -z "$ASSET_URL" ]] && continue
    TMP_FILE=$(mktemp /tmp/yara_feed.XXXXXX)
    TMP_EXTRACT=$(mktemp -d /tmp/yara_extract.XXXXXX)

    if curl -fsSL "$ASSET_URL" -o "$TMP_FILE"; then
        if file -b --mime-type "$TMP_FILE" | grep -q "zip"; then
            mkdir -p "$TMP_EXTRACT"
            unzip -q "$TMP_FILE" -d "$TMP_EXTRACT"
            find "$TMP_EXTRACT" -name "*.yar" -o -name "*.yara" | head -n 1 | xargs -r -I{} cp "{}" "$COMMUNITY_DIR/feed_${IDX}.yar"
        else
            cp "$TMP_FILE" "$COMMUNITY_DIR/feed_${IDX}.yar"
        fi
    fi
    rm -rf "$TMP_FILE" "$TMP_EXTRACT"
done < "$SOURCES_FILE"

yarac -w "$LOCAL_RULES" "$COMMUNITY_DIR"/*.yar "${COMPILED_OUT}.tmp"
mv "${COMPILED_OUT}.tmp" "$COMPILED_OUT"
echo "[$(date -Is)] Compiled $IDX YARA source(s) -> $COMPILED_OUT"
