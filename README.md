# Linux Security Suite

A lightweight, event-driven desktop security suite and GTK3 Control Center built for minimal window managers and lightweight Linux desktops (Debian, Ubuntu, Fedora, and Arch Linux).

## Features

- **Unified GTK3 Alert Center (`trayalerts.py`):** Aggregates real-time security alerts, quarantine events, system updates, and `dunst` desktop notifications into a single system tray icon.
- **GTK3 Security Control Center (`sec-center.py`):**
  - **Dashboard & Manual Scans:** View live status of all watchers/timers and trigger on-demand YARA sweeps, signature updates, or `rkhunter` checks.
  - **Firewall Manager (`UFW`):** Toggle UFW, switch between standard and strict outbound policies, and add/delete numbered rules via `pkexec`.
  - **YARA Feed & Rule Editor:** Manage upstream `.yar` / GitHub release feeds and edit/compile custom local rules (`local_guard.yar`) directly with `yarac`.
  - **Schedules & Watchers:** Adjust automated scan schedules (`Daily`, `Weekly`, `Monthly`) and manage monitored persistence directories.
- **Real-Time Download Guard (`dl-guard.path`):** Watches `~/Downloads` passively via systemd, scans completed files and nested archives against compiled YARA rules, strips executable bits (`-x`) from downloaded binaries/scripts, and quarantines malicious hits (`chmod 000`).
- **Weekly Incremental YARA Sweep (`yara-sweep.timer`):** Scans recently modified files (`-mtime -7`) across `$HOME` and `/tmp` with idle I/O priority.
- **Persistence & Tamper Watcher (`persistence-guard.path`):** Alerts immediately on modifications to startup files, `~/.bashrc`, `~/.ssh/authorized_keys`, and browser extension directories.
- **USB Hardware Guard (`99-usb-guard.rules`):** Triggers `udev` alerts whenever unfamiliar USB Mass Storage or HID input devices are connected.
- **Auth, Port-Scan & Rootkit Monitoring:** Periodically checks `journald` for failed `sudo`/SSH logins and concentrated UFW block bursts (`sec-log-watch.timer`), runs weekly `rkhunter` checks (`rkhunter-alert.timer`), and checks for pending system updates across `apt`, `dnf`, and `pacman`.

## Installation

Clone or copy the `linux-sec-suite` directory to your machine and run the installer with `sudo` from your desktop user account:

```bash
cd linux-sec-suite
sudo ./install.sh
```

### Desktop Session Autostart

If you use a standalone window manager (such as Openbox, i3, or Sway), add the following to your session autostart script:

```bash
stalonetray &
dunst &
~/.local/bin/trayalerts.py &
```

*(Desktop environments like Xfce, MATE, or LXQt already provide a system tray, so only `dunst` and `~/.local/bin/trayalerts.py` are needed.)*

## Usage

- **Alert Center:** Click the warning triangle icon in your system tray whenever unread alerts appear, or click **Security Center** inside the Alert Center window.
- **Control Center CLI:** Launch `~/.local/bin/sec-center.py` directly from your terminal or application menu.
- **Quarantined Files:** Isolated files are stored with `000` permissions in `~/.local/share/dl-guard-quarantine/`.

## Uninstallation

To stop all services/timers and remove installed scripts and unit files (while preserving your logs and quarantine directory):

```bash
cd linux-sec-suite
sudo ./uninstall.sh
```
