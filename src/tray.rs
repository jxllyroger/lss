use crate::alerts::{parse_log_alerts, read_ack_offset, write_ack_offset};
use crate::config::{send_notification, Paths};
use anyhow::Result;
use ksni::blocking::TrayMethods;
use ksni::{MenuItem, Status, ToolTip};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

struct LssTray {
    unread_count: Arc<Mutex<usize>>,
    latest_summary: Arc<Mutex<String>>,
    paths: Paths,
}

impl ksni::Tray for LssTray {
    fn id(&self) -> String { "linux-sec-suite-tray".into() }

    fn icon_name(&self) -> String {
        if *self.unread_count.lock().unwrap() > 0 { "dialog-warning".into() } else { "security-high".into() }
    }

    fn status(&self) -> Status {
        if *self.unread_count.lock().unwrap() > 0 { Status::NeedsAttention } else { Status::Passive }
    }

    fn title(&self) -> String { "Linux Security Suite".into() }

    fn tool_tip(&self) -> ToolTip {
        let count = *self.unread_count.lock().unwrap();
        let latest = self.latest_summary.lock().unwrap().clone();
        if count > 0 {
            ToolTip {
                title: format!("! {count} Unread Security Alert(s)"),
                description: latest,
                icon_name: "dialog-warning".into(),
                icon_pixmap: Vec::new(),
            }
        } else {
            ToolTip {
                title: "Linux Security Suite — Protected".into(),
                description: "All watchers active. No unread alerts.".into(),
                icon_name: "security-high".into(),
                icon_pixmap: Vec::new(),
            }
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = Command::new("/usr/local/bin/lss").args(["center", "--tab", "alerts"]).spawn();
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        use ksni::menu::*;
        let count = *self.unread_count.lock().unwrap();
        vec![
            StandardItem {
                label: if count > 0 { format!("Open Alert Center ({count} unread)") } else { "Open Alert Center".into() },
                icon_name: "dialog-warning".into(),
                activate: Box::new(|_| { let _ = Command::new("/usr/local/bin/lss").args(["center", "--tab", "alerts"]).spawn(); }),
                ..Default::default()
            }.into(),
            StandardItem {
                label: "Open Security Control Center".into(),
                icon_name: "security-high".into(),
                activate: Box::new(|_| { let _ = Command::new("/usr/local/bin/lss").arg("center").spawn(); }),
                ..Default::default()
            }.into(),
            MenuItem::Separator,
            StandardItem {
                label: "Run Incremental YARA Sweep".into(),
                icon_name: "system-search".into(),
                activate: Box::new(|_| { let _ = Command::new("/usr/local/bin/lss").arg("sweep").spawn(); }),
                ..Default::default()
            }.into(),
            StandardItem {
                label: "Mark All Alerts Read".into(),
                icon_name: "edit-clear".into(),
                enabled: count > 0,
                activate: Box::new(|this: &mut Self| {
                    let (_, end_offset) = parse_log_alerts(&this.paths, 0);
                    write_ack_offset(&this.paths, end_offset);
                    *this.unread_count.lock().unwrap() = 0;
                    *this.latest_summary.lock().unwrap() = String::new();
                }),
                ..Default::default()
            }.into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit Tray Applet".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|_| std::process::exit(0)),
                ..Default::default()
            }.into(),
        ]
    }
}

fn spawn_tray_instance(unread: &Arc<Mutex<usize>>, summary: &Arc<Mutex<String>>, paths: &Paths) -> Option<ksni::blocking::Handle<LssTray>> {
    LssTray {
        unread_count: Arc::clone(unread),
        latest_summary: Arc::clone(summary),
        paths: paths.clone(),
    }.spawn().ok()
}

pub fn run_tray(paths: Paths) -> Result<()> {
    let unread_count = Arc::new(Mutex::new(0usize));
    let latest_summary = Arc::new(Mutex::new(String::new()));

    // Try registering immediately if a native StatusNotifierWatcher (KDE/Waybar/Xfce) is active
    let mut handle = spawn_tray_instance(&unread_count, &latest_summary, &paths);
    let mut snix_child: Option<Child> = None;

    loop {
        let ack = read_ack_offset(&paths);
        let (items, _) = parse_log_alerts(&paths, ack);
        let new_count = items.len();
        let top_msg = items.first().map(|i| format!("[{}] {}", i.category, i.detail)).unwrap_or_default();

        let prev_count = {
            let mut c = unread_count.lock().unwrap();
            let old = *c;
            *c = new_count;
            old
        };
        *latest_summary.lock().unwrap() = top_msg.clone();

        if new_count > 0 && handle.is_none() {
            if let Ok(child) = Command::new("snixembed").spawn() {
                snix_child = Some(child);
                thread::sleep(Duration::from_millis(500));
                handle = spawn_tray_instance(&unread_count, &latest_summary, &paths);
            }
        } else if new_count == 0 && snix_child.is_some() {
            handle = None;
            if let Some(mut child) = snix_child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        if new_count != prev_count {
            if let Some(ref h) = handle {
                h.update(|_| {});
            }
            if new_count > prev_count && !top_msg.is_empty() {
                let stacked_body = if new_count > 1 {
                    let older: Vec<String> = items
                        .iter()
                        .skip(1)
                        .take(3)
                        .map(|i| format!("• [{}] {}", i.category, i.detail))
                        .collect();
                    format!("{top_msg}\n{}", older.join("\n"))
                } else {
                    top_msg.clone()
                };
                let title = if new_count > 1 {
                    format!("Security Alerts ({new_count} unread)")
                } else {
                    "Security Alert".to_string()
                };
                send_notification(&title, &stacked_body, true);
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}
