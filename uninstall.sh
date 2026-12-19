#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo: sudo ./uninstall.sh"
    exit 1
fi

TARGET_USER="${SUDO_USER:-}"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
    echo "Please invoke via sudo from your normal desktop user account."
    exit 1
fi
TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
USER_UID=$(id -u "$TARGET_USER")

sudo -u "$TARGET_USER" XDG_RUNTIME_DIR="/run/user/$USER_UID" systemctl --user disable --now \
    dl-guard.path persistence-guard.path yara-update.timer yara-sweep.timer 2>/dev/null || true

systemctl disable --now apt-tray-check.timer rkhunter-alert.timer sec-log-watch.timer 2>/dev/null || true

rm -f /etc/systemd/system/{apt-tray-check.*,rkhunter-alert.*,sec-log-watch.*}
rm -f /etc/udev/rules.d/99-usb-guard.rules
rm -rf /etc/linux-sec-suite
rm -f /usr/local/sbin/{apt-tray-check.sh,rkhunter-tray-check.sh,sec-log-watch.sh,usb-guard-alert.sh}
rm -f "$TARGET_HOME/.config/systemd/user"/{dl-guard.*,notify-fail@.service,persistence-guard.*,yara-update.*,yara-sweep.*}
rm -rf "$TARGET_HOME/.config/linux-sec-suite"
rm -f "$TARGET_HOME/.local/share/applications/sec-center.desktop"
rm -f "$TARGET_HOME/.local/bin"/{trayalerts.py,sec-center.py,dl-guard.sh,update-yara-rules.sh,yara-sweep.sh,persistence-alert.sh,cve-check.sh,lss-update.sh}

udevadm control --reload-rules
systemctl daemon-reload
sudo -u "$TARGET_USER" XDG_RUNTIME_DIR="/run/user/$USER_UID" systemctl --user daemon-reload
echo "Uninstalled Linux Security Suite (logs & quarantine preserved in ~/.local/state and ~/.local/share)."
