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

echo "[1/6] Installing core security & GTK3 dependencies..."
if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y --no-install-recommends \
        ufw yara rkhunter python3-gi gir1.2-gtk-3.0 python3-cairo \
        libnotify-bin git curl unzip p7zip-full file pkexec
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y \
        ufw yara rkhunter python3-gobject gtk3 python3-cairo \
        libnotify git curl unzip p7zip file polkit
elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed \
        ufw yara rkhunter python-gobject gtk3 python-cairo \
        libnotify git curl unzip p7zip file polkit pacman-contrib
else
    echo "Unsupported package manager. Install ufw, yara, rkhunter, gtk3, and python-gobject manually."
    exit 1
fi

echo "[2/6] Configuring UFW firewall..."
systemctl disable --now firewalld 2>/dev/null || true
systemctl enable --now ufw
ufw default deny incoming
ufw default allow outgoing
ufw logging on
ufw --force enable

echo "[3/6] Installing user scripts, desktop entry & YARA rules for $TARGET_USER..."
install -d -o "$TARGET_USER" -g "$TARGET_USER" \
    "$TARGET_HOME/.local/bin" \
    "$TARGET_HOME/.local/share/yara" \
    "$TARGET_HOME/.local/share/dl-guard-quarantine" \
    "$TARGET_HOME/.local/state" \
    "$TARGET_HOME/.local/share/applications" \
    "$TARGET_HOME/.config/systemd/user" \
    "$TARGET_HOME/.config/linux-sec-suite"

install -m 755 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR"/bin/* "$TARGET_HOME/.local/bin/"
if [[ ! -f "$TARGET_HOME/.local/share/yara/local_guard.yar" ]]; then
    install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR/yara/local_guard.yar" "$TARGET_HOME/.local/share/yara/"
fi
install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR/VERSION" "$TARGET_HOME/.config/linux-sec-suite/VERSION"
install -m 644 -o "$TARGET_USER" -g "$TARGET_USER" "$SUITE_DIR"/systemd/user/* "$TARGET_HOME/.config/systemd/user/"

sed "s|__HOME__|$TARGET_HOME|g" "$SUITE_DIR/desktop/sec-center.desktop" > "$TARGET_HOME/.local/share/applications/sec-center.desktop"
chown "$TARGET_USER:$TARGET_USER" "$TARGET_HOME/.local/share/applications/sec-center.desktop"

echo "[4/6] Installing root watchers, udev rules, and system timers..."
for s in "$SUITE_DIR"/sbin/*.sh; do
    dest="/usr/local/sbin/$(basename "$s")"
    sed -e "s|__HOME__|$TARGET_HOME|g" -e "s|__USER__|$TARGET_USER|g" "$s" > "$dest"
    chmod 755 "$dest"
done

install -d -m 755 /etc/linux-sec-suite
[[ -f /etc/linux-sec-suite/usb-whitelist.conf ]] || echo "# Trusted USB devices (VID:PID # Description)" > /etc/linux-sec-suite/usb-whitelist.conf
install -m 644 "$SUITE_DIR/udev/99-usb-guard.rules" /etc/udev/rules.d/
install -d -m 755 /etc/polkit-1/rules.d
install -m 644 "$SUITE_DIR/polkit/49-linux-sec-suite.rules" /etc/polkit-1/rules.d/
install -m 644 "$SUITE_DIR"/systemd/system/* /etc/systemd/system/

udevadm control --reload-rules
systemctl daemon-reload
systemctl enable --now apt-tray-check.timer rkhunter-alert.timer sec-log-watch.timer

echo "[5/6] Initializing rkhunter baseline & compiling YARA rules..."
[[ -f /etc/default/rkhunter ]] && sed -i 's/^#*APT_AUTOGEN=.*/APT_AUTOGEN="true"/' /etc/default/rkhunter || true
rkhunter --propupd >/dev/null 2>&1 || true
su - "$TARGET_USER" -c "$TARGET_HOME/.local/bin/update-yara-rules.sh" || true

echo "[6/6] Enabling user systemd watchers & timers..."
USER_UID=$(id -u "$TARGET_USER")
sudo -u "$TARGET_USER" XDG_RUNTIME_DIR="/run/user/$USER_UID" systemctl --user daemon-reload
sudo -u "$TARGET_USER" XDG_RUNTIME_DIR="/run/user/$USER_UID" systemctl --user enable --now \
    dl-guard.path persistence-guard.path yara-update.timer yara-sweep.timer

echo ""
echo "Installation complete!"
echo "Add '~/.local/bin/trayalerts.py &' to your desktop session autostart."
echo "(If using a minimal window manager without a panel or notification daemon, ensure a system tray and libnotify daemon are running.)"
