# Linux Security Suite

A lightweight, event-driven desktop security suite and GTK3 Control Center built for Linux desktops and window managers (Debian, Ubuntu, Fedora, and Arch Linux).

## Features

- **Unified GTK3 Alert Center (`trayalerts.py`):** Aggregates real-time security alerts, quarantine events, system updates, and desktop notifications into a single system tray icon.
- **GTK3 Security Control Center (`sec-center.py`):**
  - **Dashboard & Manual Scans:** View live status of all watchers/timers and trigger on-demand YARA sweeps, signature updates, or `rkhunter` checks.
  - **Firewall Manager (`UFW`):** Toggle UFW, switch between standard and strict outbound policies, and add/delete numbered rules via `sudo`.
  - **YARA Feed & Rule Editor:** Manage upstream `.yar` / GitHub release feeds and edit/compile custom local rules (`local_guard.yar`) directly with `yarac`.
  - **Schedules & Watchers:** Adjust automated scan schedules (`Daily`, `Weekly`, `Monthly`) and manage monitored persistence directories.
- **Real-Time Download Guard (`dl-guard.path`):** Watches `~/Downloads` passively via systemd, scans completed files and nested archives against compiled YARA rules, strips executable bits (`-x`) from downloaded binaries/scripts, and quarantines malicious hits (`chmod 000`).
- **Weekly Incremental YARA Sweep (`yara-sweep.timer`):** Scans recently modified files (`-mtime -7`) across `$HOME` and `/tmp` with idle I/O priority.
- **Persistence & Tamper Watcher (`persistence-guard.path`):** Alerts immediately on modifications to startup files, `~/.bashrc`, `~/.ssh/authorized_keys`, and browser extension directories.
- **USB Hardware Guard (`99-usb-guard.rules`):** Triggers `udev` alerts whenever unfamiliar USB Mass Storage or HID input devices are connected.
- **Auth, Port-Scan & Rootkit Monitoring:** Periodically checks `journald` for failed `sudo`/SSH logins and concentrated UFW block bursts (`sec-log-watch.timer`), runs weekly `rkhunter` checks (`rkhunter-alert.timer`), and checks for pending system updates across `apt`, `dnf`, and `pacman`.

## Installation

Clone or copy the repository to your machine and run the installer with `sudo` from your desktop user account:

```bash
git clone https://github.com/jxllyroger/lss
cd lss
sudo ./install.sh
```

### Desktop Session Autostart

Add the tray alert applet to your desktop environment or window manager autostart:

```bash
~/.local/bin/trayalerts.py &
```

*(Note: `trayalerts.py` uses standard GTK3 system tray and `libnotify` interfaces, so it works out of the box with Xfce, MATE, LXQt, GNOME/AppIndicator, KDE, or standalone panels/trays like `tint2`, `polybar`, `waybar`, or `stalonetray` paired with any notification daemon.)*

## Usage

- **Alert Center:** Click the warning triangle icon in your system tray whenever unread alerts appear, or click **Security Center** inside the Alert Center window.
- **Control Center Launcher:** Open **Security Control Center** from your application menu or run `~/.local/bin/sec-center.py`.
- **Quarantined Files:** Isolated files are stored with `000` permissions in `~/.local/share/dl-guard-quarantine/`.

## Uninstallation

To stop all services/timers and remove installed scripts and unit files (while preserving your logs and quarantine directory):

```bash
cd lss
sudo ./uninstall.sh
```
