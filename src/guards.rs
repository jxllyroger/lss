use crate::config::{append_log, send_notification, Paths, APP_VERSION, RAW_VERSION_URL, REPO_GIT_URL};
use crate::yara_engine::{load_compiled_rules, load_hash_db, scan_bytes, scan_file};
use anyhow::{anyhow, Result};
use chrono::Local;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

pub fn run_dl_guard(paths: &Paths) -> Result<()> {
    paths.ensure_user_dirs()?;
    if !paths.downloads.exists() {
        return Ok(());
    }
    if let Ok(meta) = fs::metadata(&paths.combined_yarac) {
        if let Ok(modified) = meta.modified() {
            if SystemTime::now().duration_since(modified).unwrap_or_default() > Duration::from_secs(14 * 86400) {
                send_notification("Download Guard: Stale Signatures", "YARA rules are over 14 days old.", false);
            }
        }
    }

    let rules = load_compiled_rules(paths)?;
    let existing_cache = fs::read_to_string(&paths.sha_cache_file).unwrap_or_default();
    let mut seen: HashSet<String> = existing_cache.lines().filter_map(|l| l.split_whitespace().next().map(String::from)).collect();

    for entry in fs::read_dir(&paths.downloads)?.flatten() {
        let path = entry.path();
        if !path.is_file() { continue; }
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if fname.ends_with(".part") || fname.ends_with(".crdownload") || fname.ends_with(".tmp") { continue; }

        let Ok(meta) = fs::metadata(&path) else { continue; };
        // Hash in chunks so a huge download is never loaded into memory whole.
        let Ok(mut file) = fs::File::open(&path) else { continue; };
        let mut hasher = Sha256::new();
        if std::io::copy(&mut file, &mut hasher).is_err() { continue; }
        let sha = format!("{:x}-{}:{}", hasher.finalize(), meta.len(), meta.mtime());
        if seen.contains(&sha) { continue; }

        let oversized = meta.len() > 250 * 1_048_576;
        let limit = if oversized { 4096 } else { u64::MAX };
        let mut data = Vec::new();
        let Ok(file) = fs::File::open(&path) else { continue; };
        if file.take(limit).read_to_end(&mut data).is_err() { continue; }

        let mime = infer::get(&data).map(|t| t.mime_type()).unwrap_or("application/octet-stream");
        let hash_db = load_hash_db(paths);
        let raw_sha = sha.split('-').next().unwrap_or("");
        let mut hits = Vec::new();
        if hash_db.contains(raw_sha) {
            hits.push("MalwareBazaar.SHA256".to_string());
        }
        if oversized {
            let _ = append_log(&paths.log_file, "WARN", "UNSCANNED", &format!("FILE={fname} is over 250 MB (hash check only)"));
        } else {
            hits.extend(scan_bytes(&rules, &data));
            if hits.is_empty() {
                hits = scan_archive_bytes(&rules, &data, mime, fname);
            }
        }

        if !hits.is_empty() {
            let hit_str = hits.join(",");
            let (level, title) = match quarantine_path(paths, &path) {
                Ok(()) => ("QUARANTINED", "Download Guard: Quarantined!"),
                Err(_) => ("ALERT", "Download Guard: Threat NOT quarantined"),
            };
            let _ = append_log(&paths.log_file, level, &format!("YARA=({hit_str})"), &format!("FILE={fname} MIME={mime}"));
            send_notification(title, &format!("{fname}\n{hit_str}"), true);
        } else if is_executable_payload(&data, mime, fname) {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(meta.mode() & !0o111));
            let _ = append_log(&paths.log_file, "WARN", "EXEC", &format!("FILE={fname} MIME={mime} (-x stripped)"));
            send_notification("Download Guard: Executable", &format!("{fname} (-x stripped)"), false);
        }

        // Recorded only after handling, so an interrupted scan is retried.
        if let Ok(mut cf) = fs::OpenOptions::new().create(true).append(true).open(&paths.sha_cache_file) {
            let _ = writeln!(cf, "{sha}  {}", path.display());
        }
        seen.insert(sha);
    }
    Ok(())
}

fn scan_archive_bytes(rules: &yara_x::Rules, data: &[u8], mime: &str, fname: &str) -> Vec<String> {
    if mime == "application/zip" || fname.ends_with(".zip") {
        if let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) {
            for i in 0..archive.len() {
                if let Ok(mut file) = archive.by_index(i) {
                    if file.is_file() && file.size() <= 50 * 1_048_576 {
                        let mut buf = Vec::new();
                        if file.read_to_end(&mut buf).is_ok() {
                            let h = scan_bytes(rules, &buf);
                            if !h.is_empty() { return h; }
                        }
                    }
                }
            }
        }
    } else if mime == "application/gzip" || fname.ends_with(".tar.gz") || fname.ends_with(".tgz") {
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(std::io::Cursor::new(data)));
        if let Ok(entries) = archive.entries() {
            for mut entry in entries.flatten() {
                if entry.size() <= 50 * 1_048_576 {
                    let mut buf = Vec::new();
                    if entry.read_to_end(&mut buf).is_ok() {
                        let h = scan_bytes(rules, &buf);
                        if !h.is_empty() { return h; }
                    }
                }
            }
        }
    } else if mime == "application/x-tar" || fname.ends_with(".tar") {
        let mut archive = tar::Archive::new(std::io::Cursor::new(data));
        if let Ok(entries) = archive.entries() {
            for mut entry in entries.flatten() {
                if entry.size() <= 50 * 1_048_576 {
                    let mut buf = Vec::new();
                    if entry.read_to_end(&mut buf).is_ok() {
                        let h = scan_bytes(rules, &buf);
                        if !h.is_empty() { return h; }
                    }
                }
            }
        }
    }
    Vec::new()
}

fn is_executable_payload(data: &[u8], mime: &str, fname: &str) -> bool {
    data.starts_with(b"\x7fELF") || data.starts_with(b"MZ") || data.starts_with(b"#!")
        || mime.contains("executable") || mime.contains("dosexec")
        || fname.ends_with(".sh") || fname.ends_with(".run") || fname.ends_with(".AppImage")
}

pub fn run_sweep(paths: &Paths) -> Result<usize> {
    paths.ensure_user_dirs()?;
    if !paths.combined_yarac.exists() { return Ok(0); }
    let rules = load_compiled_rules(paths)?;
    let cutoff = SystemTime::now() - Duration::from_secs(7 * 86400);
    let mut hit_count = 0usize;

    let scan_roots = [
        paths.downloads.clone(),
        paths.home.join("Desktop"),
        paths.home.join(".local/share"),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
    ];
    for root in &scan_roots {
        if !root.exists() { continue; }
        let walker = WalkDir::new(root).same_file_system(true).into_iter().filter_entry(|e| {
            let p = e.path();
            if p.starts_with(&paths.quarantine_dir) { return false; }
            if e.depth() > 1 && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
                return false;
            }
            true
        });

        for entry in walker.flatten() {
            let p = entry.path();
            if !p.is_file() || matches!(p.extension().and_then(|x| x.to_str()), Some("yar" | "yara" | "yarac")) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue; };
            if meta.len() > 50 * 1_048_576 || meta.modified().unwrap_or(SystemTime::UNIX_EPOCH) < cutoff {
                continue;
            }
            let hits = scan_file(&rules, p);
            if !hits.is_empty() {
                hit_count += 1;
                let msg = format!("{} ({})", p.display(), hits.join(", "));
                let _ = append_log(&paths.log_file, "ALERT", "YARA-SWEEP", &msg);
                send_notification("YARA Sweep Hit!", &msg, true);
            }
        }
    }
    Ok(hit_count)
}

pub fn run_persistence_alert(paths: &Paths) -> Result<()> {
    paths.ensure_user_dirs()?;
    let mut watched: Vec<PathBuf> = Vec::new();
    if let Ok(content) = fs::read_to_string(&paths.persist_path_unit) {
        for line in content.lines() {
            if let Some(raw) = line.strip_prefix("PathChanged=") {
                watched.push(PathBuf::from(raw.trim().replace("%h", &paths.home.to_string_lossy())));
            }
        }
    }
    if watched.is_empty() {
        watched = vec![
            paths.home.join(".config/openbox/autostart"),
            paths.home.join(".config/autostart"),
            paths.home.join(".ssh/authorized_keys"),
            paths.home.join(".bashrc"),
            paths.home.join(".mozilla/extensions"),
        ];
    }

    let recent = SystemTime::now() - Duration::from_secs(15);
    let mut changed = Vec::new();
    for target in watched {
        if !target.exists() { continue; }
        for entry in WalkDir::new(&target).max_depth(2).into_iter().flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.modified().unwrap_or(SystemTime::UNIX_EPOCH) >= recent {
                    changed.push(entry.path().display().to_string());
                }
            }
        }
    }

    let detail = if changed.is_empty() { "watched startup/SSH config files".to_string() } else { changed.join(", ") };
    append_log(&paths.log_file, "ALERT", "PERSISTENCE", &format!("Change detected in: {detail}"))?;
    Ok(())
}

pub fn run_cve_check(paths: &Paths, alert: bool) -> Result<String> {
    let cve_re = Regex::new(r"CVE-\d{4}-\d+")?;
    let mut out_msg = String::new();

    if Command::new("apt-get").arg("--version").output().is_ok() {
        let upg = Command::new("apt-get").args(["-s", "upgrade"]).output()?;
        let stdout = String::from_utf8_lossy(&upg.stdout);
        let mut pkgs: Vec<String> = stdout
            .lines()
            .filter(|l| l.starts_with("Inst ") && l.to_lowercase().contains("security"))
            .filter_map(|l| l.split_whitespace().nth(1).map(String::from))
            .collect();
        pkgs.sort();
        pkgs.dedup();
        if !pkgs.is_empty() {
            let count = pkgs.len();
            let sample = pkgs.iter().take(6).cloned().collect::<Vec<_>>().join(" ");
            let mut cve_part = String::new();
            if let Ok(deb) = Command::new("debsecan").arg("--only-fixed").output() {
                let d_out = String::from_utf8_lossy(&deb.stdout);
                let mut cves: Vec<String> = cve_re.find_iter(&d_out).map(|m| m.as_str().to_string()).collect();
                cves.sort();
                cves.dedup();
                if !cves.is_empty() {
                    cve_part = format!("| CVEs: {}", cves.into_iter().take(6).collect::<Vec<_>>().join(" "));
                }
            }
            out_msg = format!("CVE_HITS ({count} security pkg(s): {sample} {cve_part})");
        }
    } else if Command::new("dnf").arg("--version").output().is_ok() {
        let dnf = Command::new("dnf").args(["updateinfo", "list", "--security", "--available", "-q"]).output()?;
        let stdout = String::from_utf8_lossy(&dnf.stdout);
        let mut cves: Vec<String> = cve_re.find_iter(&stdout).map(|m| m.as_str().to_string()).collect();
        cves.sort();
        cves.dedup();
        if !cves.is_empty() {
            let count = cves.len();
            out_msg = format!("CVE_HITS ({count} advisory/ies: {})", cves.into_iter().take(6).collect::<Vec<_>>().join(" "));
        }
    } else if Command::new("arch-audit").arg("--version").output().is_ok() {
        let aa = Command::new("arch-audit").arg("-u").output()?;
        let stdout = String::from_utf8_lossy(&aa.stdout);
        let mut cves: Vec<String> = cve_re.find_iter(&stdout).map(|m| m.as_str().to_string()).collect();
        cves.sort();
        cves.dedup();
        if !cves.is_empty() {
            let count = cves.len();
            out_msg = format!("CVE_HITS ({count} vulnerable pkg(s): {})", cves.into_iter().take(6).collect::<Vec<_>>().join(" "));
        }
    }

    if out_msg.is_empty() {
        return Ok("NO_KNOWN_UNPATCHED_CVES".to_string());
    }
    if alert {
        let existing = fs::read_to_string(&paths.log_file).unwrap_or_default();
        if !existing.contains(&out_msg) {
            let _ = append_log(&paths.log_file, "ALERT", "CVE", &out_msg);
            send_notification("Security Alert: Unpatched CVEs", &out_msg, true);
        }
    }
    Ok(out_msg)
}

pub fn check_remote_version() -> Result<String> {
    let body = ureq::get(RAW_VERSION_URL)
        .header("User-Agent", "linux-sec-suite/2.0")
        .call()?
        .body_mut()
        .read_to_string()?;
    let ver = body.trim().to_string();
    if ver.is_empty() { return Err(anyhow!("Empty VERSION response from GitHub")); }
    Ok(ver)
}

pub fn is_newer_version(remote: &str, local: &str) -> bool {
    let parse = |v: &str| -> Vec<u32> {
        v.trim_start_matches('v')
            .split('.')
            .filter_map(|p| p.parse::<u32>().ok())
            .collect()
    };
    parse(remote) > parse(local)
}

pub fn run_self_update(paths: &Paths, apply: bool) -> Result<String> {
    let remote = check_remote_version()?;
    if !apply {
        return Ok(if !is_newer_version(&remote, APP_VERSION) {
            format!("UP_TO_DATE ({APP_VERSION})")
        } else {
            format!("UPDATE_AVAILABLE ({APP_VERSION} -> {remote})")
        });
    }

    let cache_repo = paths.home.join(".local/share/lss-repo");
    if cache_repo.join(".git").exists() {
        let _ = Command::new("git").args(["-C", &cache_repo.to_string_lossy(), "fetch", "--depth", "1", "origin", "main"]).status();
        let _ = Command::new("git").args(["-C", &cache_repo.to_string_lossy(), "reset", "--hard", "origin/main"]).status();
    } else {
        let _ = fs::remove_dir_all(&cache_repo);
        let status = Command::new("git").args(["clone", "--depth", "1", REPO_GIT_URL, &cache_repo.to_string_lossy()]).status()?;
        if !status.success() { return Err(anyhow!("Failed to clone repository from {REPO_GIT_URL}")); }
    }

    let install_sh = cache_repo.join("install.sh");
    let status = if Command::new("sudo").args(["-n", "true"]).status().map(|s| s.success()).unwrap_or(false) {
        Command::new("sudo").arg(&install_sh).status()?
    } else {
        Command::new("x-terminal-emulator").args(["-e", "sudo", &install_sh.to_string_lossy()]).status()?
    };
    if !status.success() { return Err(anyhow!("Installer returned non-zero exit code")); }
    send_notification("Linux Security Suite", &format!("Updated to version {remote}"), false);
    Ok(format!("UPDATED to {remote}"))
}

#[derive(Clone, Debug)]
pub struct ScanHit {
    pub path: PathBuf,
    pub reasons: Vec<String>,
    pub quarantined: bool,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub hits: Vec<ScanHit>,
}

pub fn quarantine_path(paths: &Paths, path: &Path) -> Result<()> {
    paths.ensure_user_dirs()?;
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("threat.bin");
    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let mut dest = paths.quarantine_dir.join(format!("{stamp}_{fname}"));
    let mut n = 1;
    while dest.exists() {
        dest = paths.quarantine_dir.join(format!("{stamp}-{n}_{fname}"));
        n += 1;
    }
    let is_link = fs::symlink_metadata(path)?.file_type().is_symlink();
    if fs::rename(path, &dest).is_err() {
        // rename() cannot cross filesystems (/tmp, /media): copy, then remove.
        fs::copy(path, &dest)?;
        if let Err(e) = fs::remove_file(path) {
            let _ = fs::remove_file(&dest);
            return Err(e.into());
        }
    }
    if !is_link {
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o000))?;
    }
    Ok(())
}

pub fn scan_target(paths: &Paths, target: &Path, auto_quarantine: bool) -> Result<ScanReport> {
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    scan_target_with_progress(paths, target, auto_quarantine, counter, cancel)
}

pub fn scan_target_with_progress(
    paths: &Paths,
    target: &Path,
    auto_quarantine: bool,
    progress: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<ScanReport> {
    paths.ensure_user_dirs()?;
    if !target.exists() {
        return Err(anyhow!("Target path does not exist: {}", target.display()));
    }
    let rules = load_compiled_rules(paths)?;
    let hash_db = load_hash_db(paths);
    let mut files_scanned = 0usize;
    let mut hits = Vec::new();

    let walker = WalkDir::new(target).into_iter().filter_entry(|e| !e.path().starts_with(&paths.quarantine_dir));
    for entry in walker.flatten() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if matches!(p.extension().and_then(|x| x.to_str()), Some("yar" | "yara" | "yarac")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue; };
        if meta.len() > 250 * 1_048_576 {
            continue;
        }
        let Ok(data) = fs::read(p) else { continue; };
        files_scanned += 1;
        progress.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let mut hasher = Sha256::new();
        hasher.update(&data);
        let hex = format!("{:x}", hasher.finalize());

        let mut reasons = Vec::new();
        if hash_db.contains(&hex) {
            reasons.push("MalwareBazaar.SHA256".to_string());
        }
        reasons.extend(scan_bytes(&rules, &data));
        if reasons.is_empty() {
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let mime = infer::get(&data).map(|t| t.mime_type()).unwrap_or("application/octet-stream");
            reasons.extend(scan_archive_bytes(&rules, &data, mime, fname));
        }

        if !reasons.is_empty() {
            let mut quarantined = false;
            let hit_str = reasons.join(",");
            if auto_quarantine && quarantine_path(paths, p).is_ok() {
                quarantined = true;
                let _ = append_log(&paths.log_file, "QUARANTINED", &format!("SCAN=({hit_str})"), &format!("FILE={}", p.display()));
            } else {
                let _ = append_log(&paths.log_file, "ALERT", &format!("SCAN=({hit_str})"), &format!("FILE={}", p.display()));
            }
            hits.push(ScanHit { path: p.to_path_buf(), reasons, quarantined });
        }
    }

    Ok(ScanReport { files_scanned, hits })
}
