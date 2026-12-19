use anyhow::{Context, Result};
use chrono::Local;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_GIT_URL: &str = "https://github.com/jxllyroger/lss.git";
pub const RAW_VERSION_URL: &str = "https://raw.githubusercontent.com/jxllyroger/lss/main/VERSION";
pub const DEFAULT_YARA_FEED: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest|core.*\\.zip";

#[derive(Clone, Debug)]
pub struct Paths {
    pub home: PathBuf,
    pub downloads: PathBuf,
    pub yara_dir: PathBuf,
    pub yara_feeds_dir: PathBuf,
    pub local_yar: PathBuf,
    pub combined_yarac: PathBuf,
    pub hash_db_file: PathBuf,
    pub quarantine_dir: PathBuf,
    pub state_dir: PathBuf,
    pub log_file: PathBuf,
    pub sha_cache_file: PathBuf,
    pub ack_file: PathBuf,
    pub config_dir: PathBuf,
    pub sources_file: PathBuf,
    pub systemd_user_dir: PathBuf,
    pub persist_path_unit: PathBuf,
    pub sweep_timer_unit: PathBuf,
}

impl Paths {
    pub fn resolve() -> Result<Self> {
        let home = std::env::var("HOME")
            .map(PathBuf::from)
            .context("HOME environment variable not set")?;
        Self::for_home(&home)
    }

    pub fn for_home(home: &Path) -> Result<Self> {
        let local_share = home.join(".local/share");
        let yara_dir = local_share.join("yara");
        let state_dir = home.join(".local/state");
        let config_dir = home.join(".config/linux-sec-suite");
        let systemd_user_dir = home.join(".config/systemd/user");

        Ok(Self {
            downloads: home.join("Downloads"),
            yara_feeds_dir: yara_dir.join("feeds"),
            local_yar: yara_dir.join("local_guard.yar"),
            combined_yarac: yara_dir.join("combined.yarac"),
            hash_db_file: yara_dir.join("malwarebazaar.sha256"),
            yara_dir,
            quarantine_dir: local_share.join("dl-guard-quarantine"),
            log_file: state_dir.join("dl-guard.log"),
            sha_cache_file: state_dir.join("dl-guard.sha256"),
            ack_file: state_dir.join("trayalerts.ack"),
            state_dir,
            sources_file: config_dir.join("yara-sources.txt"),
            config_dir,
            persist_path_unit: systemd_user_dir.join("persistence-guard.path"),
            sweep_timer_unit: systemd_user_dir.join("yara-sweep.timer"),
            systemd_user_dir,
            home: home.to_path_buf(),
        })
    }

    pub fn ensure_user_dirs(&self) -> Result<()> {
        for dir in [
            &self.yara_dir,
            &self.yara_feeds_dir,
            &self.quarantine_dir,
            &self.state_dir,
            &self.config_dir,
            &self.systemd_user_dir,
        ] {
            fs::create_dir_all(dir)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.quarantine_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

pub fn append_log(log_path: &Path, level: &str, category: &str, message: &str) -> Result<()> {
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let ts = Local::now().to_rfc3339();
    let mut f = OpenOptions::new().create(true).append(true).open(log_path)?;
    writeln!(f, "[{ts}] {level} {category} {message}")?;
    Ok(())
}

pub fn send_notification(summary: &str, body: &str, critical: bool) {
    let Ok(conn) = zbus::blocking::Connection::session() else { return; };
    let mut hints: std::collections::HashMap<&str, zbus::zvariant::Value> = std::collections::HashMap::new();
    hints.insert("urgency", zbus::zvariant::Value::U8(if critical { 2 } else { 1 }));
    let icon = if critical { "dialog-warning" } else { "security-high" };
    let actions: Vec<&str> = Vec::new();
    let _ = conn.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &("Linux Security Suite", 0u32, icon, summary, body, actions, hints, -1i32),
    );
}
