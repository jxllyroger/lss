use crate::alerts::{
    delete_quarantined, list_quarantined, parse_log_alerts, read_ack_offset, restore_quarantined,
    trust_usb_device, write_ack_offset, AlertAction, AlertItem, QuarantinedFile,
};
use crate::config::{Paths, APP_VERSION, DEFAULT_YARA_FEED};
use crate::guards::{quarantine_path, run_cve_check, run_self_update, run_sweep, scan_target_with_progress, ScanReport};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use crate::yara_engine::{compile_all_rules, load_hash_db, update_feeds_and_compile, validate_yar_source};
use crate::hostguard::{parse_ip, watched_paths, INTEGRITY_LIST};
use anyhow::Result;
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::fs;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

// Same palette as the immota dashboard.
static LIGHT: AtomicBool = AtomicBool::new(false);

fn pick(light: (u8, u8, u8), dark: (u8, u8, u8)) -> Color32 {
    let (r, g, b) = if LIGHT.load(Ordering::Relaxed) { light } else { dark };
    Color32::from_rgb(r, g, b)
}

fn bg_canvas() -> Color32 { pick((244, 246, 248), (11, 15, 20)) }
fn bg_sidebar() -> Color32 { pick((255, 255, 255), (18, 24, 32)) }
fn bg_card() -> Color32 { pick((255, 255, 255), (18, 24, 32)) }
fn bg_card_alt() -> Color32 { pick((236, 240, 244), (28, 36, 48)) }
fn border_subtle() -> Color32 { pick((227, 232, 238), (34, 44, 56)) }
fn accent_emerald() -> Color32 { pick((13, 148, 136), (45, 212, 191)) }
fn accent_cyan() -> Color32 { pick((13, 148, 136), (45, 212, 191)) }
fn accent_amber() -> Color32 { pick((180, 83, 9), (251, 191, 36)) }
fn accent_crimson() -> Color32 { pick((220, 38, 38), (248, 113, 113)) }
fn text_primary() -> Color32 { pick((16, 24, 32), (232, 237, 243)) }
fn text_muted() -> Color32 { pick((100, 116, 139), (139, 155, 176)) }

fn draw_shield(ui: &mut egui::Ui, size: f32, color: Color32) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = |x: f32, y: f32| egui::pos2(r.left() + x * size, r.top() + y * size);
    let outline = vec![p(0.5, 0.03), p(0.9, 0.17), p(0.9, 0.52), p(0.75, 0.79), p(0.5, 0.97), p(0.25, 0.79), p(0.1, 0.52), p(0.1, 0.17)];
    ui.painter().add(egui::Shape::convex_polygon(outline, color, Stroke::NONE));
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Overview,
    Scanner,
    Alerts,
    Firewall,
    Yara,
    Schedules,
    Integrity,
}

enum BgMsg {
    Status(String),
    UfwRules(String),
    ReloadUfw,
    ScanDone(Result<ScanReport, String>),
    RefreshAll,
}

#[derive(Clone)]
struct ServiceStatus {
    name: &'static str,
    subtitle: &'static str,
    is_user: bool,
    unit: &'static str,
    active: bool,
}

pub struct SecCenterApp {
    paths: Paths,
    tab: NavTab,
    status_msg: String,
    busy: bool,
    tx: Sender<BgMsg>,
    rx: Receiver<BgMsg>,
    services: Vec<ServiceStatus>,
    scan_path_input: String,
    scan_auto_quarantine: bool,
    scan_report: Option<ScanReport>,
    scan_progress: Arc<AtomicUsize>,
    scan_cancel: Arc<AtomicBool>,
    scanning_active: bool,
    hash_sig_count: usize,
    system_users: Vec<(String, String)>,
    unread_alerts: Vec<AlertItem>,
    all_alerts: Vec<AlertItem>,
    show_all_alerts: bool,
    log_end_offset: u64,
    quarantine_files: Vec<QuarantinedFile>,
    ufw_output: String,
    ufw_action_idx: usize,
    ufw_dir_idx: usize,
    ufw_port_input: String,
    yara_sources_buf: String,
    local_yar_buf: String,
    yara_lint_msg: Option<Result<(), String>>,
    sweep_sched_idx: usize,
    ban_ip_input: String,
    ban_ttl_idx: usize,
    watched_paths_buf: String,
}

impl SecCenterApp {
    pub fn new(paths: Paths, initial_tab: NavTab, initial_scan: Option<std::path::PathBuf>) -> Self {
        let (tx, rx) = mpsc::channel();
        let light = fs::read_to_string(paths.config_dir.join("theme")).is_ok_and(|t| t.trim() == "light");
        LIGHT.store(light, Ordering::Relaxed);
        let mut app = Self {
            paths: paths.clone(),
            tab: initial_tab,
            status_msg: "System telemetry ready.".into(),
            busy: false,
            tx,
            rx,
            services: Vec::new(),
            scan_path_input: initial_scan.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| paths.downloads.to_string_lossy().to_string()),
            scan_auto_quarantine: false,
            scan_report: None,
            scan_progress: Arc::new(AtomicUsize::new(0)),
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scanning_active: false,
            hash_sig_count: 0,
            system_users: Vec::new(),
            unread_alerts: Vec::new(),
            all_alerts: Vec::new(),
            show_all_alerts: false,
            log_end_offset: 0,
            quarantine_files: Vec::new(),
            ufw_output: "Click 'Refresh Rules' to inspect active UFW firewall policies.".into(),
            ufw_action_idx: 0,
            ufw_dir_idx: 0,
            ufw_port_input: String::new(),
            yara_sources_buf: String::new(),
            local_yar_buf: String::new(),
            yara_lint_msg: None,
            sweep_sched_idx: 1,
            ban_ip_input: String::new(),
            ban_ttl_idx: 0,
            watched_paths_buf: String::new(),
        };
        app.refresh_all();
        app.load_editors();
        if let Some(target) = initial_scan {
            app.start_scan(target);
        }
        app
    }

    fn start_scan(&mut self, expanded: std::path::PathBuf) {
        self.scan_progress.store(0, Ordering::Relaxed);
        self.scan_cancel.store(false, Ordering::Relaxed);
        self.scanning_active = true;
        let auto_q = self.scan_auto_quarantine;
        let prog = Arc::clone(&self.scan_progress);
        let canc = Arc::clone(&self.scan_cancel);
        self.spawn_task(&format!("Scanning {}...", expanded.display()), move |p, tx| {
            let res = scan_target_with_progress(&p, &expanded, auto_q, prog, canc).map_err(|e| e.to_string());
            let msg = match &res {
                Ok(r) => format!("Scan complete: {} file(s) scanned, {} threat(s) found.", r.files_scanned, r.hits.len()),
                Err(e) => format!("Scan error: {e}"),
            };
            let _ = tx.send(BgMsg::ScanDone(res));
            let _ = tx.send(BgMsg::Status(msg));
            let _ = tx.send(BgMsg::RefreshAll);
        });
    }

    fn spawn_task<F>(&mut self, start_msg: &str, f: F)
    where
        F: FnOnce(Paths, Sender<BgMsg>) + Send + 'static,
    {
        self.busy = true;
        self.status_msg = start_msg.to_string();
        let p = self.paths.clone();
        let tx = self.tx.clone();
        thread::spawn(move || f(p, tx));
    }

    fn refresh_all(&mut self) {
        let checks = [
            ("Download Guard", "Real-time ~/Downloads YARA & MIME filter", true, "dl-guard.path"),
            ("Persistence Watcher", "Monitors SSH keys, autostart & shell rc", true, "persistence-guard.path"),
            ("Incremental YARA Sweep", "Scheduled 7-day $HOME & /tmp scan", true, "yara-sweep.timer"),
            ("YARA Feed Updater", "Pulls & compiles YARA-Forge signatures", true, "yara-update.timer"),
            ("Rootkit Hunter", "Weekly rkhunter integrity verification", false, "rkhunter-alert.timer"),
            ("CVE & Package Audit", "Daily security patch & CVE scanner", false, "apt-tray-check.timer"),
            ("Auth & Port-Scan Guard", "Detects sudo/SSH brute-force & UFW bursts", false, "sec-log-watch.timer"),
            ("File Integrity", "Hourly hash check of system files", false, "integrity-check.timer"),
            ("Ban Expiry", "Lifts temporary IP bans on time", false, "ban-prune.timer"),
        ];
        self.services = checks
            .into_iter()
            .map(|(name, subtitle, is_user, unit)| {
                let mut cmd = Command::new("systemctl");
                if is_user { cmd.arg("--user"); }
                cmd.args(["is-active", unit]);
                let active = cmd.output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active").unwrap_or(false);
                ServiceStatus { name, subtitle, is_user, unit, active }
            })
            .collect();

        let ack = read_ack_offset(&self.paths);
        let (alerts, end_off) = parse_log_alerts(&self.paths, ack);
        let (history, _) = parse_log_alerts(&self.paths, 0);
        self.unread_alerts = alerts;
        self.all_alerts = history;
        self.log_end_offset = end_off;
        self.quarantine_files = list_quarantined(&self.paths);
        self.hash_sig_count = load_hash_db(&self.paths).len();
        self.system_users = fs::read_to_string("/etc/passwd")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let parts: Vec<&str> = l.split(':').collect();
                if parts.len() >= 6 {
                    let uid: u32 = parts[2].parse().ok()?;
                    let home = parts[5];
                    if (1000..65534).contains(&uid) && std::path::Path::new(home).exists() {
                        return Some((parts[0].to_string(), home.to_string()));
                    }
                }
                None
            })
            .collect();
    }

    fn load_editors(&mut self) {
        self.yara_sources_buf = fs::read_to_string(&self.paths.sources_file).unwrap_or_else(|_| format!("{DEFAULT_YARA_FEED}\n"));
        self.local_yar_buf = fs::read_to_string(&self.paths.local_yar).unwrap_or_default();
        self.yara_lint_msg = Some(validate_yar_source(&self.local_yar_buf).map_err(|e| e.to_string()));

        if let Ok(content) = fs::read_to_string(&self.paths.persist_path_unit) {
            let lines: Vec<String> = content.lines().filter_map(|l| l.strip_prefix("PathChanged=").map(|s| s.trim().to_string())).collect();
            self.watched_paths_buf = lines.join("\n");
        }
    }

    fn apply_theme(&self, ctx: &egui::Context) {
        let mut visuals = if LIGHT.load(Ordering::Relaxed) { egui::Visuals::light() } else { egui::Visuals::dark() };
        visuals.panel_fill = bg_canvas();
        visuals.window_fill = bg_sidebar();
        visuals.extreme_bg_color = bg_canvas();
        visuals.widgets.noninteractive.bg_fill = bg_card();
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, border_subtle());
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, text_primary());
        visuals.widgets.inactive.bg_fill = bg_card_alt();
        visuals.widgets.inactive.weak_bg_fill = bg_card_alt();
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
        visuals.widgets.hovered.bg_fill = border_subtle();
        visuals.widgets.hovered.weak_bg_fill = border_subtle();
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
        visuals.widgets.active.bg_fill = accent_emerald();
        visuals.selection.bg_fill = pick((204, 238, 235), (16, 48, 46));
        visuals.selection.stroke = Stroke::new(1.0, accent_emerald());
        ctx.set_visuals(visuals);
    }

    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let active_count = self.services.iter().filter(|s| s.active).count();
        let total = self.services.len();
        let all_good = active_count == total && self.unread_alerts.is_empty();

        let (banner_border, badge_color, headline, subline) = if !self.unread_alerts.is_empty() {
            (
                accent_amber(),
                accent_amber(),
                format!("ATTENTION REQUIRED — {} UNREAD ALERT(S)", self.unread_alerts.len()),
                "Review flagged security events or quarantined files in Alerts & Quarantine.".to_string(),
            )
        } else if all_good {
            (
                accent_emerald(),
                accent_emerald(),
                "SYSTEM PROTECTED — ALL SHIELDS ACTIVE".to_string(),
                format!("{active_count}/{total} real-time watchers and scheduled scanners are online."),
            )
        } else {
            (
                accent_amber(),
                accent_amber(),
                format!("PARTIAL COVERAGE — {active_count}/{total} SHIELDS ACTIVE"),
                "One or more systemd watchers or timers are currently inactive.".to_string(),
            )
        };

        egui::Frame::new()
            .fill(bg_card())
            .stroke(Stroke::new(1.5, banner_border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    draw_shield(ui, 36.0, badge_color);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(headline).size(17.0).strong().color(text_primary()));
                        ui.label(RichText::new(subline).size(13.0).color(text_muted()));
                    });
                });
            });

        ui.add_space(12.0);
        ui.label(RichText::new("ACTIVE PROTECTION LAYERS").size(12.0).strong().color(accent_cyan()));
        ui.add_space(6.0);

        egui::Grid::new("shields_grid")
            .num_columns(2)
            .spacing([12.0, 10.0])
            .show(ui, |ui| {
                for (idx, svc) in self.services.clone().into_iter().enumerate() {
                    egui::Frame::new()
                        .fill(bg_card())
                        .stroke(Stroke::new(1.0, border_subtle()))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_min_width(335.0); ui.set_max_width(335.0);
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(svc.name).strong().size(14.0).color(text_primary()));
                                    ui.add(egui::Label::new(RichText::new(svc.subtitle).size(11.5).color(text_muted())).wrap());
                                });
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Restart").clicked() {
                                        let unit = svc.unit;
                                        let is_user = svc.is_user;
                                        self.spawn_task(&format!("Restarting {unit}..."), move |_, tx| {
                                            if is_user {
                                                let _ = Command::new("systemctl").args(["--user", "restart", unit]).status();
                                            } else {
                                                let _ = Command::new("x-terminal-emulator").args(["-e", "sudo", "systemctl", "restart", unit]).status();
                                            }
                                            let _ = tx.send(BgMsg::Status(format!("Restarted {unit}.")));
                                            let _ = tx.send(BgMsg::RefreshAll);
                                        });
                                    }
                                    let (txt, col) = if svc.active { ("ACTIVE", accent_emerald()) } else { ("INACTIVE", accent_crimson()) };
                                    ui.label(RichText::new(txt).strong().size(11.5).color(col));
                                });
                            });
                        });
                    if idx % 2 == 1 {
                        ui.end_row();
                    }
                }
            });

        ui.add_space(14.0);
        ui.label(RichText::new("QUICK ACTIONS & ON-DEMAND SCANS").size(12.0).strong().color(accent_cyan()));
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("Run YARA Sweep")).clicked() {
                self.spawn_task("Running 7-day incremental YARA sweep...", |p, tx| {
                    let msg = run_sweep(&p).map(|h| format!("Sweep complete: {h} hit(s).")).unwrap_or_else(|e| format!("Error: {e}"));
                    let _ = tx.send(BgMsg::Status(msg));
                    let _ = tx.send(BgMsg::RefreshAll);
                });
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Update YARA Signatures")).clicked() {
                self.spawn_task("Pulling & compiling YARA-Forge signatures...", |p, tx| {
                    let msg = update_feeds_and_compile(&p).unwrap_or_else(|e| format!("Error: {e}"));
                    let _ = tx.send(BgMsg::Status(msg));
                    let _ = tx.send(BgMsg::RefreshAll);
                });
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Run CVE Audit")).clicked() {
                self.spawn_task("Checking installed packages against CVE advisories...", |p, tx| {
                    let msg = run_cve_check(&p, true).unwrap_or_else(|e| format!("Error: {e}"));
                    let _ = tx.send(BgMsg::Status(msg));
                    let _ = tx.send(BgMsg::RefreshAll);
                });
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Run rkhunter Check")).clicked() {
                self.spawn_task("Launching rkhunter check in terminal...", |_, tx| {
                    let _ = Command::new("x-terminal-emulator").args(["-e", "sudo", "systemctl", "start", "rkhunter-alert.service"]).status();
                    let _ = tx.send(BgMsg::Status("rkhunter check completed.".into()));
                    let _ = tx.send(BgMsg::RefreshAll);
                });
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Check Suite Updates")).clicked() {
                self.spawn_task("Checking GitHub for Linux Security Suite updates...", |p, tx| {
                    let msg = run_self_update(&p, false).unwrap_or_else(|e| format!("Error: {e}"));
                    let _ = tx.send(BgMsg::Status(msg));
                });
            }
        });
    }

    fn render_scanner(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("MULTI-ENGINE ON-DEMAND SCANNER (YARA-X + MALWAREBAZAAR SHA-256)").size(12.0).strong().color(accent_cyan()));
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "Active Signatures: YARA-X ruleset + {} MalwareBazaar SHA-256 threat hashes",
                self.hash_sig_count
            ))
            .size(12.0)
            .color(text_muted()),
        );
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Quick Targets:").size(12.0).color(text_muted()));
            if ui.small_button("~/Downloads").clicked() {
                self.scan_path_input = self.paths.downloads.to_string_lossy().to_string();
            }
            if ui.small_button("~/Desktop").clicked() {
                self.scan_path_input = self.paths.home.join("Desktop").to_string_lossy().to_string();
            }
            if ui.small_button("/tmp").clicked() {
                self.scan_path_input = "/tmp".to_string();
            }
            if ui.small_button("/media").clicked() {
                self.scan_path_input = "/media".to_string();
            }
            if ui.small_button("/home").clicked() {
                self.scan_path_input = "/home".to_string();
            }
            for (uname, uhome) in &self.system_users {
                if ui.small_button(format!("User: {uname}")).clicked() {
                    self.scan_path_input = uhome.clone();
                }
            }
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.scan_path_input)
                    .hint_text("Enter file or directory path to scan...")
                    .desired_width(440.0),
            );
            if ui.button("Browse...").clicked() {
                if let Ok(out) = Command::new("zenity").args(["--file-selection", "--directory", "--title=Select Folder to Scan"]).output() {
                    let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !chosen.is_empty() { self.scan_path_input = chosen; }
                } else if let Ok(out) = Command::new("kdialog").args(["--getexistingdirectory", &self.paths.home.to_string_lossy()]).output() {
                    let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !chosen.is_empty() { self.scan_path_input = chosen; }
                }
            }
        });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.scan_auto_quarantine, "Automatically quarantine detections (chmod 000)");
            ui.add_space(12.0);
            if self.scanning_active {
                if ui.button("Stop Scan").clicked() {
                    self.scan_cancel.store(true, Ordering::Relaxed);
                }
                let checked = self.scan_progress.load(Ordering::Relaxed);
                ui.label(RichText::new(format!("{checked} file(s) checked...")).color(accent_cyan()));
            } else if ui.add_enabled(!self.busy, egui::Button::new("Start Scan")).clicked() {
                let raw_target = self.scan_path_input.trim().to_string();
                let expanded = if let Some(rest) = raw_target.strip_prefix("~/") {
                    self.paths.home.join(rest)
                } else {
                    std::path::PathBuf::from(raw_target)
                };
                self.start_scan(expanded);
            }
        });

        ui.add_space(12.0);
        if let Some(ref report) = self.scan_report.clone() {
            let clean = report.hits.is_empty();
            let border = if clean { accent_emerald() } else { accent_crimson() };
            egui::Frame::new()
                .fill(bg_card())
                .stroke(Stroke::new(1.2, border))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(if clean { "CLEAN SCAN" } else { "THREATS DETECTED" }).strong().color(border));
                        ui.label(RichText::new(format!("• Scanned {} file(s) • {} detection(s)", report.files_scanned, report.hits.len())).color(text_primary()));
                    });
                });

            ui.add_space(8.0);
            for (idx, hit) in report.hits.iter().enumerate() {
                egui::Frame::new()
                    .fill(bg_card())
                    .stroke(Stroke::new(1.0, accent_crimson()))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(hit.path.display().to_string()).strong().color(text_primary()));
                                ui.label(RichText::new(format!("Match: {}", hit.reasons.join(", "))).size(12.0).color(accent_amber()));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if hit.quarantined {
                                    ui.label(RichText::new("QUARANTINED").strong().color(accent_emerald()));
                                } else if ui.button("Quarantine").clicked() {
                                    if quarantine_path(&self.paths, &hit.path).is_ok() {
                                        if let Some(ref mut rep) = self.scan_report { rep.hits[idx].quarantined = true; }
                                        self.refresh_all();
                                        self.status_msg = format!("Quarantined {}", hit.path.display());
                                    }
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }
        }
    }

    fn render_alerts(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let title = if self.show_all_alerts { "ALL SECURITY EVENT HISTORY" } else { "UNREAD SECURITY ALERTS" };
            ui.label(RichText::new(title).size(12.0).strong().color(accent_cyan()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let toggle_lbl = if self.show_all_alerts { "Show Unread Only" } else { "Show Full History" };
                if ui.button(toggle_lbl).clicked() {
                    self.show_all_alerts = !self.show_all_alerts;
                }
                if ui.add_enabled(!self.unread_alerts.is_empty(), egui::Button::new("Mark All Read")).clicked() {
                    write_ack_offset(&self.paths, self.log_end_offset);
                    self.unread_alerts.clear();
                    self.status_msg = "All alerts marked read.".into();
                }
            });
        });
        ui.add_space(6.0);

        let active_list = if self.show_all_alerts { &self.all_alerts } else { &self.unread_alerts };
        if active_list.is_empty() {
            egui::Frame::new()
                .fill(bg_card())
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.label(RichText::new("No unread security alerts. Your system event queue is clear.").color(text_muted()));
                });
        } else {
            let alerts_clone = active_list.clone();
            for item in alerts_clone {
                let accent = if item.level == "QUARANTINED" || item.level == "ALERT" { accent_crimson() } else { accent_amber() };
                egui::Frame::new()
                    .fill(bg_card())
                    .stroke(Stroke::new(1.0, accent))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&item.level).strong().color(accent));
                                    ui.label(RichText::new(format!("• {}", item.category)).strong().color(text_primary()));
                                    ui.label(RichText::new(&item.timestamp).size(11.0).color(text_muted()));
                                });
                                ui.label(RichText::new(&item.detail).color(text_primary()));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                match &item.action {
                                    Some(AlertAction::TrustUsb { vid_pid, label }) => {
                                        if ui.button("Trust USB").clicked() {
                                            trust_usb_device(vid_pid, label);
                                            self.status_msg = format!("Whitelisted USB device {vid_pid}");
                                        }
                                    }
                                    Some(AlertAction::SuiteUpdate) => {
                                        if ui.button("Apply Suite Update").clicked() {
                                            self.spawn_task("Applying suite update...", |p, tx| {
                                                let msg = run_self_update(&p, true).unwrap_or_else(|e| format!("Error: {e}"));
                                                let _ = tx.send(BgMsg::Status(msg));
                                            });
                                        }
                                    }
                                    Some(AlertAction::SystemUpdates) => {
                                        if ui.button("Upgrade System").clicked() {
                                            let cmd = "if command -v apt >/dev/null; then sudo apt update && sudo apt upgrade; elif command -v dnf >/dev/null; then sudo dnf upgrade; elif command -v pacman >/dev/null; then sudo pacman -Syu; fi; read -rp 'Done. Press Enter...'";
                                            let _ = Command::new("x-terminal-emulator").args(["-e", "bash", "-c", cmd]).spawn();
                                        }
                                    }
                                    _ => {}
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }
        }

        ui.add_space(14.0);
        ui.label(RichText::new("TRUSTED USB WHITELIST (/etc/linux-sec-suite/usb-whitelist.conf)").size(12.0).strong().color(accent_cyan()));
        ui.add_space(6.0);
        let wl_entries: Vec<String> = fs::read_to_string("/etc/linux-sec-suite/usb-whitelist.conf")
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        if wl_entries.is_empty() {
            egui::Frame::new()
                .fill(bg_card())
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.label(RichText::new("No trusted USB devices configured.").color(text_muted()));
                });
        } else {
            for entry in wl_entries {
                let vid_pid = entry.split_whitespace().next().unwrap_or("").to_string();
                egui::Frame::new()
                    .fill(bg_card())
                    .stroke(Stroke::new(1.0, border_subtle()))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&entry).monospace().color(text_primary()));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("Revoke").clicked() && vid_pid.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
                                    let cmd = format!("sudo sed -i '/^{vid_pid}/d' /etc/linux-sec-suite/usb-whitelist.conf");
                                    let _ = Command::new("x-terminal-emulator").args(["-e", "bash", "-c", &cmd]).spawn();
                                    self.status_msg = format!("Revoked USB whitelist entry {vid_pid}");
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }
        }

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("QUARANTINED FILES (CHMOD 000 ISOLATION)").size(12.0).strong().color(accent_cyan()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Open Folder").clicked() {
                    let _ = Command::new("xdg-open").arg(&self.paths.quarantine_dir).spawn();
                }
            });
        });
        ui.add_space(6.0);

        if self.quarantine_files.is_empty() {
            egui::Frame::new()
                .fill(bg_card())
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.label(RichText::new("Quarantine vault is empty.").color(text_muted()));
                });
        } else {
            let q_clone = self.quarantine_files.clone();
            for qf in q_clone {
                egui::Frame::new()
                    .fill(bg_card())
                    .stroke(Stroke::new(1.0, border_subtle()))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&qf.name).strong().color(text_primary()));
                            ui.label(RichText::new(format!("({} bytes)", qf.size_bytes)).size(11.5).color(text_muted()));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("Delete").clicked() {
                                    let _ = delete_quarantined(&qf);
                                    self.refresh_all();
                                    self.status_msg = format!("Deleted {}", qf.name);
                                }
                                if ui.button("Restore").clicked() {
                                    let _ = restore_quarantined(&self.paths, &qf);
                                    self.refresh_all();
                                    self.status_msg = format!("Restored {} to ~/Downloads", qf.name);
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }
        }
    }

    fn load_ufw(&mut self) {
        self.spawn_task("Loading UFW firewall rules...", |_, tx| {
            let out = if Command::new("sudo").args(["-n", "true"]).status().map(|s| s.success()).unwrap_or(false) {
                Command::new("sudo")
                    .args(["ufw", "status", "numbered"])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_else(|e| format!("UFW error: {e}"))
            } else {
                let tmp = format!("/tmp/lss_ufw_{}.txt", std::process::id());
                let cmd = format!("sudo ufw status numbered > {tmp}");
                let _ = Command::new("x-terminal-emulator").args(["-e", "bash", "-c", &cmd]).status();
                let res = fs::read_to_string(&tmp).unwrap_or_else(|_| "Unable to read UFW status.".into());
                let _ = fs::remove_file(&tmp);
                res
            };
            let _ = tx.send(BgMsg::UfwRules(out));
            let _ = tx.send(BgMsg::Status("UFW rules loaded.".into()));
        });
    }

    fn run_ufw_cmd(&mut self, args: Vec<String>, done_msg: &'static str) {
        self.spawn_task("Applying UFW firewall change...", move |_, tx| {
            let mut cmd = Command::new("x-terminal-emulator");
            cmd.args(["-e", "sudo"]);
            cmd.args(&args);
            let _ = cmd.status();
            let _ = tx.send(BgMsg::Status(done_msg.into()));
            // Rule numbers shift after every change; never leave a stale list on screen.
            let _ = tx.send(BgMsg::ReloadUfw);
        });
    }

    fn render_firewall(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("FIREWALL POLICY & PRESETS (UFW)").size(12.0).strong().color(accent_cyan()));
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("Refresh Rules")).clicked() {
                self.load_ufw();
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Enable UFW")).clicked() {
                self.run_ufw_cmd(vec!["ufw".into(), "--force".into(), "enable".into()], "UFW enabled.");
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Disable UFW")).clicked() {
                self.run_ufw_cmd(vec!["ufw".into(), "disable".into()], "UFW disabled.");
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Strict Outbound")).clicked() {
                self.run_ufw_cmd(
                    vec![
                        "bash".into(),
                        "-c".into(),
                        "ufw default deny outgoing && ufw allow out 53 && ufw allow out 80/tcp && ufw allow out 443/tcp && ufw allow out 443/udp && ufw allow out 123/udp && ufw allow out 22/tcp".into(),
                    ],
                    "Applied strict outbound policy.",
                );
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Standard Outbound")).clicked() {
                self.run_ufw_cmd(
                    vec!["ufw".into(), "default".into(), "allow".into(), "outgoing".into()],
                    "Allowed standard outbound traffic.",
                );
            }
        });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let actions = ["allow", "deny", "limit"];
            let dirs = ["in", "out"];
            egui::ComboBox::from_id_salt("ufw_act")
                .selected_text(actions[self.ufw_action_idx])
                .show_ui(ui, |ui| {
                    for (i, a) in actions.iter().enumerate() {
                        ui.selectable_value(&mut self.ufw_action_idx, i, *a);
                    }
                });
            egui::ComboBox::from_id_salt("ufw_dir")
                .selected_text(dirs[self.ufw_dir_idx])
                .show_ui(ui, |ui| {
                    for (i, d) in dirs.iter().enumerate() {
                        ui.selectable_value(&mut self.ufw_dir_idx, i, *d);
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut self.ufw_port_input)
                    .hint_text("Port/proto (e.g. 22/tcp or 443)")
                    .desired_width(220.0),
            );
            if ui.button("+ Add Rule").clicked() {
                let port = self.ufw_port_input.trim().to_string();
                let valid = !port.is_empty() && port.chars().all(|c| c.is_ascii_alphanumeric() || "/:.".contains(c));
                if valid {
                    self.ufw_port_input.clear();
                    self.run_ufw_cmd(
                        vec!["ufw".into(), actions[self.ufw_action_idx].into(), dirs[self.ufw_dir_idx].into(), port],
                        "Added UFW rule.",
                    );
                } else {
                    self.status_msg = "Invalid port/protocol format.".into();
                }
            }
        });

        ui.add_space(10.0);
        ui.label(RichText::new("BLOCK AN IP ADDRESS").size(12.0).strong().color(accent_cyan()));
        ui.horizontal(|ui| {
            let durations = [("1 hour", 3600u64), ("24 hours", 86400), ("Permanent", 0)];
            ui.add(egui::TextEdit::singleline(&mut self.ban_ip_input).hint_text("192.168.1.99").desired_width(220.0));
            egui::ComboBox::from_id_salt("ban_ttl")
                .selected_text(durations[self.ban_ttl_idx].0)
                .show_ui(ui, |ui| {
                    for (i, (label, _)) in durations.iter().enumerate() {
                        ui.selectable_value(&mut self.ban_ttl_idx, i, *label);
                    }
                });
            if ui.add_enabled(!self.busy, egui::Button::new("Ban IP")).clicked() {
                match parse_ip(&self.ban_ip_input) {
                    Ok(ip) => {
                        self.ban_ip_input.clear();
                        let ttl = durations[self.ban_ttl_idx].1.to_string();
                        self.run_ufw_cmd(
                            vec!["/usr/local/bin/lss".into(), "ban".into(), ip.to_string(), "--ttl".into(), ttl],
                            "IP banned. Use Delete on its rule to unban.",
                        );
                    }
                    Err(e) => self.status_msg = e.to_string(),
                }
            }
        });

        ui.add_space(10.0);
        egui::Frame::new()
            .fill(bg_card())
            .stroke(Stroke::new(1.0, border_subtle()))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                for line in self.ufw_output.clone().lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix('[') {
                        if let Some((num_str, rule_txt)) = rest.split_once(']') {
                            let num = num_str.trim().to_string();
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("[{num}]")).monospace().color(accent_cyan()));
                                ui.label(RichText::new(rule_txt.trim()).monospace().color(text_primary()));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Delete").clicked() && num.chars().all(|c| c.is_ascii_digit()) {
                                        self.run_ufw_cmd(
                                            vec!["ufw".into(), "--force".into(), "delete".into(), num],
                                            "Deleted UFW rule.",
                                        );
                                    }
                                });
                            });
                            continue;
                        }
                    }
                    ui.label(RichText::new(line).monospace().color(text_muted()));
                }
            });
    }

    fn render_integrity(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("WATCHED SYSTEM FILES").size(12.0).strong().color(accent_cyan()));
        ui.label(
            RichText::new("Trusted hashes are stored as root, so programs running as you cannot rewrite them. Changes show up under Alerts.")
                .size(12.0)
                .color(text_muted()),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("Check now")).clicked() {
                self.run_root_terminal(&["systemctl", "start", "integrity-check.service"], "Integrity check finished.");
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Accept current files")).clicked() {
                self.run_root_terminal(&["/usr/local/bin/lss", "integrity-accept"], "Current files are now trusted.");
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Edit list")).clicked() {
                self.run_root_terminal(&["sensible-editor", INTEGRITY_LIST], "Watch list saved.");
            }
        });
        ui.add_space(8.0);
        for path in watched_paths(INTEGRITY_LIST.as_ref()) {
            egui::Frame::new()
                .fill(bg_card())
                .stroke(Stroke::new(1.0, border_subtle()))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(path).monospace().color(text_primary()));
                });
            ui.add_space(4.0);
        }
    }

    fn run_root_terminal(&mut self, args: &[&str], done_msg: &'static str) {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        self.spawn_task("Waiting for the terminal...", move |_, tx| {
            let _ = Command::new("x-terminal-emulator").args(["-e", "sudo"]).args(&args).status();
            let _ = tx.send(BgMsg::Status(done_msg.into()));
            let _ = tx.send(BgMsg::RefreshAll);
        });
    }

    fn render_yara(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("REMOTE YARA FEEDS (RAW .YAR OR GITHUB RELEASE API|REGEX)").size(12.0).strong().color(accent_cyan()));
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut self.yara_sources_buf)
                .font(egui::TextStyle::Monospace)
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("CUSTOM LOCAL RULES (local_guard.yar)").size(12.0).strong().color(accent_cyan()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| match &self.yara_lint_msg {
                Some(Ok(())) => {
                    ui.label(RichText::new("Syntax Valid").strong().color(accent_emerald()));
                }
                Some(Err(err)) => {
                    ui.label(RichText::new(format!("⚠ {err}")).color(accent_crimson()));
                }
                None => {}
            });
        });
        ui.add_space(4.0);

        let resp = ui.add(
            egui::TextEdit::multiline(&mut self.local_yar_buf)
                .font(egui::TextStyle::Monospace)
                .desired_rows(12)
                .desired_width(f32::INFINITY),
        );
        if resp.changed() {
            self.yara_lint_msg = Some(validate_yar_source(&self.local_yar_buf).map_err(|e| e.to_string()));
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.add_enabled(!self.busy, egui::Button::new("Save & Recompile Rules")).clicked() {
                let _ = fs::write(&self.paths.sources_file, format!("{}\n", self.yara_sources_buf.trim()));
                let _ = fs::write(&self.paths.local_yar, &self.local_yar_buf);
                self.spawn_task("Compiling YARA rules...", |p, tx| {
                    let msg = compile_all_rules(&p)
                        .map(|n| format!("Compiled {n} YARA rule source(s) successfully."))
                        .unwrap_or_else(|e| format!("Compile error: {e}"));
                    let _ = tx.send(BgMsg::Status(msg));
                });
            }
            if ui.add_enabled(!self.busy, egui::Button::new("Pull Remote Feeds Now")).clicked() {
                let _ = fs::write(&self.paths.sources_file, format!("{}\n", self.yara_sources_buf.trim()));
                let _ = fs::write(&self.paths.local_yar, &self.local_yar_buf);
                self.spawn_task("Fetching remote YARA feeds...", |p, tx| {
                    let msg = update_feeds_and_compile(&p).unwrap_or_else(|e| format!("Feed error: {e}"));
                    let _ = tx.send(BgMsg::Status(msg));
                });
            }
        });
    }

    fn render_schedules(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("INCREMENTAL YARA SWEEP SCHEDULE").size(12.0).strong().color(accent_cyan()));
        ui.add_space(6.0);

        let schedules = [
            ("Daily (00:15)", "*-*-* 00:15:00"),
            ("Weekly (Monday 00:15)", "Mon *-*-* 00:15:00"),
            ("Monthly (1st of month 00:15)", "*-*-01 00:15:00"),
        ];
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("sweep_sched")
                .selected_text(schedules[self.sweep_sched_idx].0)
                .show_ui(ui, |ui| {
                    for (i, (label, _)) in schedules.iter().enumerate() {
                        ui.selectable_value(&mut self.sweep_sched_idx, i, *label);
                    }
                });
            if ui.button("Apply Schedule").clicked() {
                let (label, cal) = schedules[self.sweep_sched_idx];
                let unit = format!(
                    "[Unit]\nDescription=Run incremental YARA sweep on schedule\n\n[Timer]\nOnCalendar={cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
                );
                let _ = fs::write(&self.paths.sweep_timer_unit, unit);
                let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
                let _ = Command::new("systemctl").args(["--user", "restart", "yara-sweep.timer"]).status();
                self.status_msg = format!("Sweep schedule updated to {label}.");
            }
        });

        ui.add_space(14.0);
        ui.label(RichText::new("MONITORED PERSISTENCE PATHS (persistence-guard.path)").size(12.0).strong().color(accent_cyan()));
        ui.add_space(4.0);
        ui.label(RichText::new("One path per line (%h expands to your home directory):").size(12.0).color(text_muted()));
        ui.add_space(4.0);

        ui.add(
            egui::TextEdit::multiline(&mut self.watched_paths_buf)
                .font(egui::TextStyle::Monospace)
                .desired_rows(8)
                .desired_width(f32::INFINITY),
        );

        ui.add_space(8.0);
        if ui.button("Save Watched Paths & Reload Daemon").clicked() {
            let entries: Vec<String> = self
                .watched_paths_buf
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .map(|l| format!("PathChanged={l}"))
                .collect();
            let unit = format!(
                "[Unit]\nDescription=Watch startup, SSH keys, and browser extensions\n\n[Path]\n{}\n\n[Install]\nWantedBy=default.target\n",
                entries.join("\n")
            );
            let _ = fs::write(&self.paths.persist_path_unit, unit);
            let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
            let _ = Command::new("systemctl").args(["--user", "restart", "persistence-guard.path"]).status();
            self.status_msg = "Monitored persistence paths updated and reloaded.".into();
        }
    }
}

impl eframe::App for SecCenterApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.apply_theme(ui.ctx());

        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgMsg::Status(s) => {
                    self.status_msg = s;
                    self.busy = false;
                    self.scanning_active = false;
                }
                BgMsg::ReloadUfw => self.load_ufw(),
                BgMsg::UfwRules(rules) => {
                    self.ufw_output = rules;
                }
                BgMsg::ScanDone(Ok(rep)) => {
                    self.scan_report = Some(rep);
                }
                BgMsg::ScanDone(Err(_)) => {}
                BgMsg::RefreshAll => {
                    self.refresh_all();
                }
            }
        }

        egui::Panel::left("nav_sidebar")
            .resizable(false)
            .default_size(215.0)
            .show(ui, |ui| {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    draw_shield(ui, 26.0, accent_emerald());
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Linux Security").strong().size(15.0).color(text_primary()));
                        ui.label(RichText::new(format!("Suite v{APP_VERSION}")).size(11.0).color(accent_cyan()));
                    });
                });
                ui.add_space(16.0);
                ui.separator();
                ui.add_space(8.0);

                let alert_label = if self.unread_alerts.is_empty() {
                    "Alerts & Quarantine".to_string()
                } else {
                    format!("Alerts ({})", self.unread_alerts.len())
                };

                let nav_items = [
                    (NavTab::Overview, "Overview & Status".to_string()),
                    (NavTab::Scanner, "File & Folder Scan".to_string()),
                    (NavTab::Alerts, alert_label),
                    (NavTab::Firewall, "Firewall (UFW)".to_string()),
                    (NavTab::Yara, "YARA Threat Intel".to_string()),
                    (NavTab::Schedules, "Watchers & Schedules".to_string()),
                    (NavTab::Integrity, "File Integrity".to_string()),
                ];

                for (tab_id, label) in nav_items {
                    let selected = self.tab == tab_id;
                    let text = if selected {
                        RichText::new(label).strong().color(accent_emerald())
                    } else {
                        RichText::new(label).color(text_primary())
                    };
                    if ui.selectable_label(selected, text).clicked() {
                        self.tab = tab_id;
                    }
                    ui.add_space(4.0);
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(10.0);
                    if ui.button("Refresh Telemetry").clicked() {
                        self.refresh_all();
                        self.status_msg = "Telemetry refreshed.".into();
                    }
                    let light = LIGHT.load(Ordering::Relaxed);
                    if ui.button(if light { "Dark mode" } else { "Light mode" }).clicked() {
                        LIGHT.store(!light, Ordering::Relaxed);
                        let _ = fs::write(self.paths.config_dir.join("theme"), if light { "dark" } else { "light" });
                        ui.ctx().request_repaint();
                    }
                });
            });

        egui::Panel::bottom("status_footer").show(ui, |ui| {
            ui.horizontal(|ui| {
                if self.busy {
                    ui.spinner();
                    ui.ctx().request_repaint_after(Duration::from_millis(150));
                }
                ui.label(RichText::new(&self.status_msg).size(12.0).color(text_muted()));
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(6.0);
                match self.tab {
                    NavTab::Overview => self.render_overview(ui),
                    NavTab::Scanner => self.render_scanner(ui),
                    NavTab::Alerts => self.render_alerts(ui),
                    NavTab::Firewall => self.render_firewall(ui),
                    NavTab::Yara => self.render_yara(ui),
                    NavTab::Schedules => self.render_schedules(ui),
                    NavTab::Integrity => self.render_integrity(ui),
                }
            });
        });
    }
}

pub fn launch_center(paths: Paths, initial_tab: NavTab, initial_scan: Option<std::path::PathBuf>) -> Result<()> {
    let icon = egui::IconData {
        rgba: include_bytes!("../assets/lss-icon.rgba").to_vec(),
        width: 128,
        height: 128,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_icon(std::sync::Arc::new(icon))
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([780.0, 520.0])
            .with_title("Linux Security Suite — Control Center"),
        ..Default::default()
    };
    eframe::run_native(
        "Linux Security Suite",
        options,
        Box::new(move |_cc| Ok(Box::new(SecCenterApp::new(paths, initial_tab, initial_scan)))),
    )
    .map_err(|e| anyhow::anyhow!("GUI error: {e}"))
}
