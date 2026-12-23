# Linux Security Suite

A lightweight, event-driven desktop security engine, D-Bus system tray daemon, and dark-mode Security Control Center written in **Rust** (`eframe`/`egui`, `yara-x`, `ksni`, and `zbus`).

## Features

- **Unified Rust Binary (`lss`):** Single compiled binary with zero Python, GTK, PyGObject, or `libyara` C library dependencies.
- **Modern Security Control Center (`lss center`):**
  - **Overview & On-Demand Scans:** Live status cards for all 9 systemd watchers/timers and one-click YARA sweeps, signature updates, CVE audits, and `rkhunter` checks.
  - **Alerts & Quarantine Vault:** Real-time security event feed with one-click USB whitelisting, system upgrades, and `chmod 000` quarantine file restoration/deletion.
  - **Firewall Manager (UFW):** Toggle UFW, apply standard or strict outbound presets, add rules, and delete numbered rules with a single click.
  - **IP bans:** Block an address for an hour, a day, or permanently; expired bans are removed every minute.
  - **File Integrity:** Hourly root-side hash check of system files, with alerts.
  - **YARA Threat Intel:** Manage remote `.yar` / GitHub release feeds and edit `local_guard.yar` with live in-memory `yara-x` syntax validation.
  - **Watchers & Schedules:** Configure automated sweep schedules (`Daily`, `Weekly`, `Monthly`) and edit monitored persistence paths.
- **Native Wayland & X11 Tray Daemon (`lss tray` / `lss-tray.service`):** StatusNotifierItem (`ksni`) D-Bus tray icon that surfaces unread alerts and desktop notifications.
- **Real-Time Download Guard (`dl-guard.path`):** Scans `~/Downloads` and nested `.zip`/`.tar`/`.tar.gz` archives in-process using `yara-x`, strips executable bits (`-x`) from downloaded binaries/scripts, and quarantines hits (`000`).
- **Persistence, USB, Auth & Rootkit Monitors:** Alerts on modifications to autostart/SSH/shell files, unfamiliar USB Mass Storage/HID devices (`udev`), failed `sudo`/SSH logins, UFW block bursts (`journald`), unpatched CVEs, and weekly `rkhunter` checks.

## Prerequisites & Installation

Clone the repository and run the installer (automatically downloads and SHA-256 verifies the pre-built `x86_64` release binary, or builds from source via `cargo` if needed):

```bash
git clone https://github.com/jxllyroger/lss.git
cd lss
sudo ./install.sh
```

*(Note: `install.sh` automatically compiles `lss` in release mode, installs `/usr/local/bin/lss`, configures UFW, and enables all user and system `systemd` units including `lss-tray.service`.)*

## Usage

- **Control Center:** Launch **Security Control Center** from your application menu or run `lss center`.
- **Alert Center:** Click the system tray icon when unread alerts appear or run `lss center --tab alerts`.
- **CLI Subcommands:** Run `lss --help` to invoke `dl-guard`, `sweep`, `update-rules`, `cve-check`, or `self-update` directly.

## Uninstallation

```bash
cd lss
sudo ./uninstall.sh
```
