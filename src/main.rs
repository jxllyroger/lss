mod alerts;
mod config;
mod guards;
mod monitors;
mod tray;
mod ui;
mod yara_engine;

use clap::{Parser, Subcommand};
use config::Paths;
use ui::NavTab;

#[derive(Parser)]
#[command(name = "lss", version, about = "Linux Security Suite")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the Security Control Center GUI (default)
    Center {
        #[arg(long, default_value = "overview")]
        tab: String,
        #[arg(long)]
        scan: Option<std::path::PathBuf>,
    },
    /// Run the system tray alert daemon
    Tray,
    /// Scan ~/Downloads for threats and quarantine hits
    DlGuard,
    /// Scan a specific file or directory with YARA-X and MalwareBazaar hashes
    Scan {
        path: std::path::PathBuf,
        #[arg(long)]
        quarantine: bool,
    },
    /// Run incremental 7-day YARA sweep across drop directories
    Sweep,
    /// Fetch remote YARA feeds and recompile combined.yarac
    UpdateRules,
    /// Log persistence file changes
    PersistenceAlert,
    /// Check for unpatched security CVEs
    CveCheck {
        #[arg(long)]
        alert: bool,
    },
    /// Check for suite updates on GitHub
    SelfUpdate {
        #[arg(long)]
        apply: bool,
    },
    /// [Root] Check system updates and trigger user CVE check
    SystemUpdateCheck { user: String },
    /// [Root] Run rkhunter and log warnings
    RkhunterCheck { user: String },
    /// [Root] Scan journald for failed auth and UFW port-scan bursts
    WatchLogs { user: String },
    /// [Root] Handle udev USB insertion event
    UsbGuard { user: String, devpath: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let paths = Paths::resolve()?;

    match cli.command.unwrap_or(Commands::Center { tab: "overview".into(), scan: None }) {
        Commands::Center { tab, scan } => {
            let nav = if scan.is_some() {
                NavTab::Scanner
            } else {
                match tab.to_lowercase().as_str() {
                    "scan" | "scanner" => NavTab::Scanner,
                    "alerts" | "quarantine" => NavTab::Alerts,
                    "firewall" | "ufw" => NavTab::Firewall,
                    "yara" => NavTab::Yara,
                    "schedules" | "watchers" => NavTab::Schedules,
                    _ => NavTab::Overview,
                }
            };
            ui::launch_center(paths, nav, scan)?;
        }
        Commands::Tray => tray::run_tray(paths)?,
        Commands::DlGuard => guards::run_dl_guard(&paths)?,
        Commands::Scan { path, quarantine } => {
            let rep = guards::scan_target(&paths, &path, quarantine)?;
            println!("Scanned {} file(s): {} threat(s) found.", rep.files_scanned, rep.hits.len());
            for h in rep.hits {
                println!("  [{}] {} ({})", if h.quarantined { "QUARANTINED" } else { "DETECTED" }, h.path.display(), h.reasons.join(", "));
            }
        }
        Commands::Sweep => {
            let hits = guards::run_sweep(&paths)?;
            println!("Sweep complete ({hits} hit(s)).");
        }
        Commands::UpdateRules => {
            let msg = yara_engine::update_feeds_and_compile(&paths)?;
            println!("{msg}");
        }
        Commands::PersistenceAlert => guards::run_persistence_alert(&paths)?,
        Commands::CveCheck { alert } => {
            let res = guards::run_cve_check(&paths, alert)?;
            println!("{res}");
        }
        Commands::SelfUpdate { apply } => {
            let res = guards::run_self_update(&paths, apply)?;
            println!("{res}");
        }
        Commands::SystemUpdateCheck { user } => monitors::run_system_update_check(&user)?,
        Commands::RkhunterCheck { user } => monitors::run_rkhunter_check(&user)?,
        Commands::WatchLogs { user } => monitors::run_watch_logs(&user)?,
        Commands::UsbGuard { user, devpath } => monitors::run_usb_guard(&user, &devpath)?,
    }
    Ok(())
}
