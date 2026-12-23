use crate::config::{Paths, RAW_VERSION_URL};
use anyhow::{anyhow, Result};
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

fn resolve_target_users(user_arg: &str) -> Result<Vec<(String, PathBuf, u32, u32)>> {
    let passwd = fs::read_to_string("/etc/passwd")?;
    let mut targets = Vec::new();
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 6 { continue; }
        let uname = parts[0];
        let Ok(uid) = parts[2].parse::<u32>() else { continue; };
        let Ok(gid) = parts[3].parse::<u32>() else { continue; };
        let home = PathBuf::from(parts[5]);
        if user_arg == "--all-users" {
            if (1000..65534).contains(&uid) && home.join(".config/linux-sec-suite").exists() {
                targets.push((uname.to_string(), home, uid, gid));
            }
        } else if uname == user_arg {
            targets.push((uname.to_string(), home, uid, gid));
            break;
        }
    }
    if targets.is_empty() && user_arg != "--all-users" {
        return Err(anyhow!("User '{user_arg}' not found in /etc/passwd"));
    }
    Ok(targets)
}

// The log lives in the user's home, so write it with the user's own rights.
// Writing or chown-ing it as root would follow a planted symlink to any file.
fn log_as_user(user_arg: &str, level: &str, category: &str, msg: &str) -> Result<()> {
    let exe = std::env::current_exe()?;
    for (_uname, home, uid, gid) in resolve_target_users(user_arg)? {
        Command::new(&exe)
            .args(["log-append", "--", level, category, msg])
            .env("HOME", &home)
            .current_dir("/")
            .uid(uid)
            .gid(gid)
            .status()?;
    }
    Ok(())
}

pub fn run_integrity_check(user: &str) -> Result<()> {
    let changes = crate::hostguard::integrity_check(
        crate::hostguard::INTEGRITY_LIST.as_ref(),
        crate::hostguard::INTEGRITY_DB.as_ref(),
    )?;
    for change in changes {
        log_as_user(user, "ALERT", "INTEGRITY", &change)?;
    }
    Ok(())
}

pub fn run_system_update_check(user: &str) -> Result<()> {
    let targets = resolve_target_users(user)?;

    let (count, pkgs): (usize, Vec<String>) = if Command::new("apt-get").arg("--version").output().is_ok() {
        let _ = Command::new("apt-get").args(["update", "-qq"]).status();
        let out = Command::new("apt-get").args(["-s", "upgrade"]).output()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let list: Vec<String> = s.lines().filter(|l| l.starts_with("Inst "))
            .filter_map(|l| l.split_whitespace().nth(1).map(String::from)).collect();
        (list.len(), list)
    } else if Command::new("dnf").arg("--version").output().is_ok() {
        let out = Command::new("dnf").args(["check-update", "-q"]).output()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let list: Vec<String> = s.lines().filter(|l| !l.trim().is_empty() && !l.starts_with("Obsoleting"))
            .filter_map(|l| l.split_whitespace().next().map(String::from)).collect();
        (list.len(), list)
    } else if Command::new("checkupdates").arg("--version").output().is_ok() {
        let out = Command::new("checkupdates").output()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let list: Vec<String> = s.lines().filter_map(|l| l.split_whitespace().next().map(String::from)).collect();
        (list.len(), list)
    } else {
        (0, Vec::new())
    };

    if count > 0 {
        let sample = pkgs.into_iter().take(8).collect::<Vec<_>>().join(" ");
        log_as_user(user, "WARN", "UPDATES", &format!("{count} package update(s) available: {sample}..."))?;
    }

    if let Ok(mut resp) = ureq::get(RAW_VERSION_URL).header("User-Agent", "linux-sec-suite/2.4").call() {
        if let Ok(remote_ver) = resp.body_mut().read_to_string() {
            let remote_ver = remote_ver.trim();
            for (uname, home, _uid, _gid) in &targets {
                if let Ok(paths) = Paths::for_home(home) {
                    if let Ok(local_ver) = fs::read_to_string(paths.config_dir.join("VERSION")) {
                        let local_ver = local_ver.trim();
                        if !remote_ver.is_empty() && crate::guards::is_newer_version(remote_ver, local_ver) {
                            let tag = format!("LSS-UPDATE({local_ver}->{remote_ver})");
                            let existing = fs::read_to_string(&paths.log_file).unwrap_or_default();
                            if !existing.contains(&tag) {
                                let _ = log_as_user(uname, "WARN", &tag, "New Linux Security Suite release available");
                            }
                        }
                    }
                }
            }
        }
    }

    for (uname, _home, _uid, _gid) in &targets {
        let _ = Command::new("su").args(["-", uname, "-c", "/usr/local/bin/lss cve-check --alert"]).status();
    }
    Ok(())
}

pub fn run_rkhunter_check(user: &str) -> Result<()> {
    let _ = Command::new("rkhunter").arg("--update").status();
    let out = Command::new("rkhunter").args(["--check", "--sk", "--rwo"]).output()?;
    let warnings = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !warnings.is_empty() {
        let compact: String = warnings.replace('\n', " ").chars().take(220).collect();
        log_as_user(user, "WARN", "RKHUNTER", &format!("{compact} (See /var/log/rkhunter.log)"))?;
    }
    Ok(())
}

pub fn run_watch_logs(user: &str) -> Result<()> {
    let j_auth = Command::new("journalctl").args(["--since", "2 minutes ago", "-q"]).output()?;
    let auth_text = String::from_utf8_lossy(&j_auth.stdout);
    let auth_re = Regex::new(r"pam_unix\(sudo:auth\): authentication failure|Failed password for|Invalid user ")?;
    let hits: Vec<&str> = auth_text.lines().filter(|l| auth_re.is_match(l)).collect();
    if !hits.is_empty() {
        let sample: String = hits[0].split_once(": ").map(|(_, r)| r).unwrap_or(hits[0]).chars().take(120).collect();
        log_as_user(user, "ALERT", "AUTH", &format!("{} failed auth event(s): {sample}", hits.len()))?;
    }

    let j_kern = Command::new("journalctl").args(["-k", "--since", "2 minutes ago", "-q"]).output()?;
    let kern_text = String::from_utf8_lossy(&j_kern.stdout);
    let src_re = Regex::new(r"SRC=([0-9a-fA-F.:]+)")?;
    let mut counts: HashMap<String, usize> = HashMap::new();
    for line in kern_text.lines().filter(|l| l.contains("UFW BLOCK")) {
        if let Some(cap) = src_re.captures(line) {
            *counts.entry(cap[1].to_string()).or_insert(0) += 1;
        }
    }
    let bursts: Vec<String> = counts.into_iter().filter(|(_, c)| *c >= 15)
        .map(|(ip, c)| format!("{ip} ({c} drops)")).collect();
    if !bursts.is_empty() {
        log_as_user(user, "WARN", "UFW-SCAN", &format!("High block burst detected from: {}", bursts.join(" ")))?;
    }
    Ok(())
}

pub fn run_usb_guard(user: &str, devpath: &str) -> Result<()> {
    let full_dev = PathBuf::from(format!("/sys{devpath}"));
    if devpath.is_empty() || !full_dev.exists() { return Ok(()); }

    let mut sys_dir = full_dev.clone();
    while sys_dir != Path::new("/sys") && !sys_dir.join("idVendor").exists() {
        let Some(parent) = sys_dir.parent() else { break; };
        sys_dir = parent.to_path_buf();
    }

    let vid = fs::read_to_string(sys_dir.join("idVendor")).unwrap_or_else(|_| "????".into()).trim().to_lowercase();
    let pid = fs::read_to_string(sys_dir.join("idProduct")).unwrap_or_else(|_| "????".into()).trim().to_lowercase();

    if let Ok(wl_text) = fs::read_to_string("/etc/linux-sec-suite/usb-whitelist.conf") {
        let needle = format!("{vid}:{pid}");
        if wl_text.lines().any(|l| l.split('#').next().unwrap_or("").trim().to_lowercase() == needle) {
            return Ok(());
        }
    }

    let runtime_dir = Path::new("/run/linux-sec-suite");
    let _ = fs::create_dir_all(runtime_dir);
    let lock = runtime_dir.join(format!("usb-guard-{vid}-{pid}.lock"));
    if let Ok(meta) = fs::metadata(&lock) {
        if meta.modified().unwrap_or(SystemTime::UNIX_EPOCH) + Duration::from_secs(5) > SystemTime::now() {
            return Ok(());
        }
    }
    let _ = fs::write(&lock, b"1");

    let manuf = fs::read_to_string(sys_dir.join("manufacturer")).unwrap_or_else(|_| "Unknown".into()).trim().to_string();
    let prod = fs::read_to_string(sys_dir.join("product")).unwrap_or_else(|_| "USB Device".into()).trim().to_string();
    let class = fs::read_to_string(full_dev.join("bInterfaceClass")).unwrap_or_default();
    let kind = match class.trim() {
        "08" => "Mass Storage",
        "03" => "HID Input",
        _ => "Device",
    };

    log_as_user(user, "ALERT", "USB", &format!("[{kind}] {manuf} {prod} ({vid}:{pid}) connected"))?;
    Ok(())
}
