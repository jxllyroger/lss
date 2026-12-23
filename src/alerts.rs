use crate::config::Paths;
use anyhow::Result;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

#[derive(Clone, Debug)]
pub struct AlertItem {
    pub timestamp: String,
    pub level: String,
    pub category: String,
    pub detail: String,
    pub action: Option<AlertAction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlertAction {
    Quarantine,
    SystemUpdates,
    SuiteUpdate,
    TrustUsb { vid_pid: String, label: String },
}

#[derive(Clone, Debug)]
pub struct QuarantinedFile {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

pub fn read_ack_offset(paths: &Paths) -> u64 {
    fs::read_to_string(&paths.ack_file)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

pub fn write_ack_offset(paths: &Paths, offset: u64) {
    let _ = fs::create_dir_all(&paths.state_dir);
    let _ = fs::write(&paths.ack_file, offset.to_string());
}

pub fn parse_log_alerts(paths: &Paths, from_offset: u64) -> (Vec<AlertItem>, u64) {
    let Ok(raw) = fs::read(&paths.log_file) else {
        return (Vec::new(), from_offset);
    };
    let total_len = raw.len() as u64;
    let start = if total_len < from_offset { 0 } else { from_offset as usize };
    let slice = String::from_utf8_lossy(&raw[start.min(raw.len())..]);

    let mut items = Vec::new();
    for line in slice.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Format: [2026-12-18T...] LEVEL CATEGORY DETAIL
        let Some(rest) = trimmed.strip_prefix('[') else { continue; };
        let Some((ts, after_ts)) = rest.split_once("] ") else { continue; };
        let mut parts = after_ts.splitn(3, ' ');
        let level = parts.next().unwrap_or("INFO").to_string();
        let category = parts.next().unwrap_or("EVENT").to_string();
        let detail = parts.next().unwrap_or("").to_string();

        if !matches!(level.as_str(), "QUARANTINED" | "ALERT" | "WARN") {
            continue;
        }

        let action = if level == "QUARANTINED" {
            Some(AlertAction::Quarantine)
        } else if category.starts_with("LSS-UPDATE") {
            Some(AlertAction::SuiteUpdate)
        } else if category == "UPDATES" {
            Some(AlertAction::SystemUpdates)
        } else if category == "USB" {
            extract_usb_info(&detail).map(|(vp, lbl)| AlertAction::TrustUsb { vid_pid: vp, label: lbl })
        } else {
            None
        };

        items.push(AlertItem {
            timestamp: ts.to_string(),
            level,
            category,
            detail,
            action,
        });
    }
    items.reverse();
    (items, total_len)
}

fn extract_usb_info(detail: &str) -> Option<(String, String)> {
    let open = detail.rfind('(')?;
    let close = detail[open..].find(')')? + open;
    let vid_pid = detail[open + 1..close].trim().to_lowercase();
    if vid_pid.len() == 9 && vid_pid.as_bytes()[4] == b':' {
        let label = detail[..open].trim().replace(['\'', '"', '\n', '\r'], " ");
        Some((vid_pid, label))
    } else {
        None
    }
}

pub fn list_quarantined(paths: &Paths) -> Vec<QuarantinedFile> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(&paths.quarantine_dir) else { return out; };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("unknown").to_string();
            out.push(QuarantinedFile { name, path: p, size_bytes: size });
        }
    }
    out.sort_by(|a, b| b.name.cmp(&a.name));
    out
}

pub fn restore_quarantined(paths: &Paths, item: &QuarantinedFile) -> Result<()> {
    let clean_name = item.name.splitn(3, '_').nth(2).unwrap_or(&item.name);
    fs::create_dir_all(&paths.downloads)?;
    let mut dest = paths.downloads.join(format!("restored_{clean_name}"));
    let mut n = 1;
    while dest.exists() {
        dest = paths.downloads.join(format!("restored{n}_{clean_name}"));
        n += 1;
    }
    fs::set_permissions(&item.path, fs::Permissions::from_mode(0o644))?;
    fs::rename(&item.path, dest)?;
    Ok(())
}

pub fn delete_quarantined(item: &QuarantinedFile) -> Result<()> {
    let _ = fs::set_permissions(&item.path, fs::Permissions::from_mode(0o600));
    fs::remove_file(&item.path)?;
    Ok(())
}

pub fn trust_usb_device(vid_pid: &str, label: &str) {
    let safe_vp: String = vid_pid.chars().filter(|c| c.is_ascii_hexdigit() || *c == ':').collect();
    let safe_lbl: String = label.chars().filter(|c| c.is_ascii_alphanumeric() || " _-[]".contains(*c)).collect();
    let cmd = format!(
        "sudo mkdir -p /etc/linux-sec-suite && sudo touch /etc/linux-sec-suite/usb-whitelist.conf && grep -qF '{safe_vp}' /etc/linux-sec-suite/usb-whitelist.conf || printf '%s\\n' '{safe_vp} # {safe_lbl}' | sudo tee -a /etc/linux-sec-suite/usb-whitelist.conf >/dev/null"
    );
    if Command::new("sudo").args(["-n", "true"]).status().map(|s| s.success()).unwrap_or(false) {
        let _ = Command::new("bash").args(["-c", &cmd]).status();
    } else {
        let _ = Command::new("x-terminal-emulator").args(["-e", "bash", "-c", &cmd]).spawn();
    }
}
