#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo: sudo ./install.sh"
    exit 1
fi

TARGET_USER="${SUDO_USER:-}"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
    echo "Please invoke via sudo from your normal desktop user account."
    exit 1
fi
TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
SUITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[1/6] Installing minimal system tools (ufw, rkhunter, libnotify)..."
if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y --no-upgrade --no-install-recommends ufw rkhunter libnotify-bin debsecan git snixembed
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y ufw rkhunter libnotify git
elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed ufw rkhunter libnotify git pacman-contrib
else
    echo "Warning: Unknown package manager. Ensure ufw, rkhunter, and libnotify are installed."
fi

echo "[2/6] Building & installing /usr/local/bin/lss..."
BIN_CANDIDATE=""
CARGO=""
if [[ -x "$TARGET_HOME/.cargo/bin/cargo" ]]; then
    CARGO="$TARGET_HOME/.cargo/bin/cargo"
elif command -v cargo >/dev/null 2>&1; then
    CARGO="$(command -v cargo)"
fi

# Build this checkout whenever possible, so local changes are what gets installed.
if [[ -n "$CARGO" ]]; then
    sudo -u "$TARGET_USER" -H env PATH="$(dirname "$CARGO"):/usr/bin:/bin" CARGO_TARGET_DIR="$SUITE_DIR/target" \
        "$CARGO" build --release --manifest-path "$SUITE_DIR/Cargo.toml"
    BIN_CANDIDATE="$SUITE_DIR/target/release/lss"
elif [[ $(uname -m) == "x86_64" ]] && command -v curl >/dev/null 2>&1; then
    VER=$(tr -d "[:space:]" < "$SUITE_DIR/VERSION")
    DL_DIR=$(mktemp -d)
    REL_URL="https://github.com/jxllyroger/lss/releases/download/v${VER}/lss-linux-x86_64"
    if curl -fsSL "$REL_URL" -o "$DL_DIR/lss-linux-x86_64" && curl -fsSL "${REL_URL}.sha256" -o "$DL_DIR/lss-linux-x86_64.sha256" \
        && (cd "$DL_DIR" && sha256sum -c lss-linux-x86_64.sha256 >/dev/null 2>&1); then
        BIN_CANDIDATE="$DL_DIR/lss-linux-x86_64"
        echo "Verified pre-built v${VER} release binary."
    fi
fi

if [[ -z "$BIN_CANDIDATE" ]]; then
    echo "Error: no pre-built binary for $(uname -m) and cargo is not installed."
    exit 1
fi

install -m 755 "$BIN_CANDIDATE" /usr/local/bin/lss

echo "[3/6] Configuring UFW firewall..."
systemctl disable --now firewalld 2>/dev/null || true
systemctl enable --now ufw
ufw default deny incoming
ufw default allow outgoing
ufw logging on
ufw --force enable

echo "[4/6] Installing user config, desktop entry & YARA rules for $TARGET_USER..."
install -d -o "$TARGET_USER" -g "$TARGET_USER" \
    "$TARGET_HOME/.local/share/yara" \
    "$TARGET_HOME/.local/share/dl-guard-quarantine" \
    "$TARGET_HOME/.local/state" \
    "$TARGET_HOME/.local/share/applications" \
    "$TARGET_HOME/.config/systemd/user" \
    "$TARGET_HOME/.config/linux-sec-suite"

# Remove legacy v1 Python/Bash scripts if upgrading
rm -f "$TARGET_HOME/.local/bin"/{trayalerts.py,sec-center.py,dl-guard.sh,update-yara-rules.sh,yara-sweep.sh,persistence-alert.sh,cve-check.sh,lss-update.sh}
rm -f /usr/local/sbin/{apt-tray-check.sh,rkhunter-tray-check.sh,sec-log-watch.sh,usb-guard-alert.sh}

if [[ ! -f "$TARGET_HOME/.local/share/yara/local_guard.yar" ]]; then
    install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR/yara/local_guard.yar" "$TARGET_HOME/.local/share/yara/"
fi
install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR/VERSION" "$TARGET_HOME/.config/linux-sec-suite/VERSION"
install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR"/systemd/user/* "$TARGET_HOME/.config/systemd/user/"
install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR/desktop/sec-center.desktop" "$TARGET_HOME/.local/share/applications/sec-center.desktop"
install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR/desktop/lss-scan.desktop" "$TARGET_HOME/.local/share/applications/lss-scan.desktop"
install -d -m 755 /usr/share/icons/hicolor/128x128/apps
install -m 644 "$SUITE_DIR/assets/lss-icon.png" /usr/share/icons/hicolor/128x128/apps/linux-sec-suite.png

echo "[5/6] Installing udev rules and system timers..."
install -d -m 755 /etc/linux-sec-suite
[[ -f /etc/linux-sec-suite/usb-whitelist.conf ]] || echo "# Trusted USB devices (VID:PID # Description)" > /etc/linux-sec-suite/usb-whitelist.conf
sed "s|__USER__|$TARGET_USER|g" "$SUITE_DIR/udev/99-usb-guard.rules" > /etc/udev/rules.d/99-usb-guard.rules
chmod 644 /etc/udev/rules.d/99-usb-guard.rules

for u in "$SUITE_DIR"/systemd/system/*; do
    dest="/etc/systemd/system/$(basename "$u")"
    sed "s|__USER__|$TARGET_USER|g" "$u" > "$dest"
    chmod 644 "$dest"
done

udevadm control --reload-rules
systemctl daemon-reload
[[ -f /etc/linux-sec-suite/integrity-paths.conf ]] || install -m 644 "$SUITE_DIR/integrity-paths.conf" /etc/linux-sec-suite/integrity-paths.conf
# A reinstall must not silently trust files that changed; only our own binary is expected to.
if [[ -f /var/lib/linux-sec-suite/integrity.db ]]; then
    /usr/local/bin/lss integrity-accept /usr/local/bin/lss
else
    /usr/local/bin/lss integrity-accept
fi
systemctl enable --now apt-tray-check.timer rkhunter-alert.timer sec-log-watch.timer integrity-check.timer ban-prune.timer

echo "[6/6] Initializing rkhunter baseline, YARA-X rules & user systemd units..."
[[ -f /etc/default/rkhunter ]] && sed -i 's/^#*APT_AUTOGEN=.*/APT_AUTOGEN="true"/' /etc/default/rkhunter || true
rkhunter --propupd >/dev/null 2>&1 || true
su - "$TARGET_USER" -c "/usr/local/bin/lss update-rules" || true

USER_UID=$(id -u "$TARGET_USER")
sudo -u "$TARGET_USER" XDG_RUNTIME_DIR="/run/user/$USER_UID" systemctl --user daemon-reload
sudo -u "$TARGET_USER" XDG_RUNTIME_DIR="/run/user/$USER_UID" systemctl --user enable --now \
    dl-guard.path persistence-guard.path yara-update.timer yara-sweep.timer lss-tray.service
sudo -u "$TARGET_USER" XDG_RUNTIME_DIR="/run/user/$USER_UID" systemctl --user restart lss-tray.service

echo ""
echo "Installation complete! (Linux Security Suite v$(cat "$SUITE_DIR/VERSION"))"
echo "Launch the Control Center via your app menu or run: lss center"
