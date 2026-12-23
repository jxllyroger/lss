//! Root-side protections: file integrity and temporary IP bans.

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const INTEGRITY_LIST: &str = "/etc/linux-sec-suite/integrity-paths.conf";
pub const INTEGRITY_DB: &str = "/var/lib/linux-sec-suite/integrity.db";
const DEFAULT_PATHS: &str = "# One absolute path per line\n/etc/hosts\n/etc/nsswitch.conf\n/etc/passwd\n/etc/sudoers\n/etc/ssh/sshd_config\n/usr/local/bin/lss\n";

struct Entry {
    trusted: String,
    alerted: String,
}

fn hash_file(path: &str) -> String {
    let Ok(mut file) = fs::File::open(path) else { return "missing".into() };
    let mut hasher = Sha256::new();
    if std::io::copy(&mut file, &mut hasher).is_err() {
        return "unreadable".into();
    }
    format!("{:x}", hasher.finalize())
}

pub fn watched_paths(list: &Path) -> Vec<String> {
    fs::read_to_string(list)
        .unwrap_or_else(|_| DEFAULT_PATHS.into())
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/'))
        .map(String::from)
        .collect()
}

fn load(db: &Path) -> BTreeMap<String, Entry> {
    let mut out = BTreeMap::new();
    for line in fs::read_to_string(db).unwrap_or_default().lines() {
        let mut parts = line.splitn(3, ' ');
        if let (Some(trusted), Some(alerted), Some(path)) = (parts.next(), parts.next(), parts.next()) {
            out.insert(path.to_string(), Entry { trusted: trusted.into(), alerted: alerted.into() });
        }
    }
    out
}

fn save(db: &Path, entries: &BTreeMap<String, Entry>) -> Result<()> {
    if let Some(dir) = db.parent() {
        fs::create_dir_all(dir)?;
    }
    let text: String = entries.iter().map(|(p, e)| format!("{} {} {p}\n", e.trusted, e.alerted)).collect();
    let tmp = db.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(tmp, db)?;
    Ok(())
}

/// Returns one message per file that changed since it was last trusted.
/// Each distinct change is reported once, not on every run.
pub fn integrity_check(list: &Path, db: &Path) -> Result<Vec<String>> {
    let mut entries = load(db);
    let mut changes = Vec::new();
    for path in watched_paths(list) {
        let current = hash_file(&path);
        let entry = entries
            .entry(path.clone())
            .or_insert_with(|| Entry { trusted: current.clone(), alerted: "-".into() });
        if current == entry.trusted {
            entry.alerted = "-".into();
        } else if current != entry.alerted {
            let what = if current == "missing" { "removed" } else { "modified" };
            changes.push(format!("{path} was {what}"));
            entry.alerted = current;
        }
    }
    save(db, &entries)?;
    Ok(changes)
}

/// Trust the current contents of every watched file, or of one of them.
pub fn integrity_accept(list: &Path, db: &Path, only: Option<&str>) -> Result<usize> {
    let mut entries = load(db);
    let mut count = 0;
    for path in watched_paths(list) {
        if only.is_some_and(|o| o != path) {
            continue;
        }
        let entry = Entry { trusted: hash_file(&path), alerted: "-".into() };
        entries.insert(path, entry);
        count += 1;
    }
    save(db, &entries)?;
    Ok(count)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn ufw(args: &[&str]) -> Result<String> {
    let out = Command::new("ufw").args(args).output()?;
    if !out.status.success() {
        return Err(anyhow!("ufw failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn parse_ip(ip: &str) -> Result<IpAddr> {
    let addr: IpAddr = ip.trim().parse().map_err(|_| anyhow!("'{ip}' is not an IP address"))?;
    if addr.is_loopback() || addr.is_unspecified() {
        return Err(anyhow!("refusing to ban {addr}"));
    }
    Ok(addr)
}

/// The expiry travels in the UFW rule comment, so there is no second list to drift.
pub fn ban(ip: &str, ttl_secs: u64) -> Result<()> {
    let ip = parse_ip(ip)?.to_string();
    let expires = if ttl_secs == 0 { 0 } else { now() + ttl_secs };
    let comment = format!("lss-ban:{expires}");
    let _ = ufw(&["delete", "deny", "from", &ip]); // replace any older ban
    ufw(&["prepend", "deny", "from", &ip, "comment", &comment])?;
    Ok(())
}

pub fn unban(ip: &str) -> Result<()> {
    let ip = parse_ip(ip)?.to_string();
    ufw(&["delete", "deny", "from", &ip])?;
    Ok(())
}

/// (ip, expiry) for every ban this program added, from `ufw show added`.
pub fn parse_bans(show_added: &str) -> Vec<(String, u64)> {
    show_added
        .lines()
        .filter_map(|line| {
            let expires = line.split("lss-ban:").nth(1)?;
            let expires = expires.trim_end_matches(['\'', '"', ' ']).parse().ok()?;
            let mut words = line.split_whitespace();
            words.find(|w| *w == "from")?;
            let ip = words.next()?;
            ip.parse::<IpAddr>().ok()?;
            Some((ip.to_string(), expires))
        })
        .collect()
}

pub fn prune_bans(all: bool) -> Result<usize> {
    let mut count = 0;
    for (ip, expires) in parse_bans(&ufw(&["show", "added"])?) {
        if all || (expires != 0 && expires <= now()) {
            ufw(&["delete", "deny", "from", &ip])?;
            count += 1;
        }
    }
    Ok(count)
}
