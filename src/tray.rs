use crate::alerts::{parse_log_alerts, read_ack_offset, write_ack_offset};
use crate::config::{send_notification, Paths};
use anyhow::Result;
use ksni::blocking::TrayMethods;
use ksni::{MenuItem, Status, ToolTip};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

struct LssTray {
    unread_count: Arc<Mutex<usize>>,
    latest_summary: Arc<Mutex<String>>,
    paths: Paths,
    immota: Arc<Mutex<Option<&'static str>>>,
}

/// White check (or exclamation mark) on a coloured shield, ARGB32.
fn shield(alert: bool, size: i32) -> ksni::Icon {
    let fill: [u8; 3] = if alert { [217, 119, 6] } else { [13, 148, 136] };
    let near = |p: (f32, f32), a: (f32, f32), b: (f32, f32)| {
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
        (p.0 - a.0 - t * dx).hypot(p.1 - a.1 - t * dy) < 0.065
    };
    let mut data = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let p = ((x as f32 + 0.5) / size as f32, (y as f32 + 0.5) / size as f32);
            let dx = (p.0 - 0.5).abs();
            let half = if p.1 < 0.5 { 0.42 } else { 0.42 * (1.0 - ((p.1 - 0.5) / 0.47).powi(2)) };
            let inside = dx <= half && p.1 >= 0.03 + 0.14 * dx / 0.42 && p.1 <= 0.97;
            let mark = if alert {
                dx < 0.07 && ((0.26..0.57).contains(&p.1) || (0.66..0.78).contains(&p.1))
            } else {
                near(p, (0.31, 0.48), (0.44, 0.61)) || near(p, (0.44, 0.61), (0.69, 0.35))
            };
            let [r, g, b] = if mark { [255, 255, 255] } else { fill };
            data.extend_from_slice(&[if inside { 255 } else { 0 }, r, g, b]);
        }
    }
    ksni::Icon { width: size, height: size, data }
}

/// None when immota is not installed for this user.
fn immota_status(paths: &Paths) -> Option<&'static str> {
    if !paths.systemd_user_dir.join("immota.service").exists() {
        return None;
    }
    let active = Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "immota.service"])
        .status()
        .is_ok_and(|s| s.success());
    if !active {
        return Some("stopped");
    }
    let state: Option<serde_json::Value> = ureq::get("http://127.0.0.1:8085/api/state")
        .config()
        .timeout_global(Some(Duration::from_secs(2)))
        .proxy(None)
        .build()
        .call()
        .ok()
        .and_then(|mut r| r.body_mut().read_json().ok());
    let gate_on = state
        .as_ref()
        .and_then(|s| s["mods"].as_array())
        .and_then(|mods| mods.iter().find(|m| m["id"] == "gate"))
        .and_then(|m| m["en"].as_bool());
    Some(match gate_on {
        Some(true) => "filtering",
        Some(false) => "paused",
        None => "running",
    })
}

impl ksni::Tray for LssTray {
    fn id(&self) -> String { "linux-sec-suite-tray".into() }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let alert = *self.unread_count.lock().unwrap() > 0;
        [22, 32, 64].into_iter().map(|size| shield(alert, size)).collect()
    }

    fn status(&self) -> Status {
        if *self.unread_count.lock().unwrap() > 0 { Status::NeedsAttention } else { Status::Active }
    }

    fn title(&self) -> String { "Linux Security Suite".into() }

    fn tool_tip(&self) -> ToolTip {
        let count = *self.unread_count.lock().unwrap();
        let latest = self.latest_summary.lock().unwrap().clone();
        if count > 0 {
            ToolTip {
                title: format!("! {count} Unread Security Alert(s)"),
                description: latest,
                icon_name: String::new(),
                icon_pixmap: Vec::new(),
            }
        } else {
            ToolTip {
                title: "Linux Security Suite — Protected".into(),
                description: "All watchers active. No unread alerts.".into(),
                icon_name: String::new(),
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
        let mut items: Vec<MenuItem<Self>> = vec![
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
        ];
        if let Some(state) = *self.immota.lock().unwrap() {
            items.insert(0, MenuItem::Separator);
            items.insert(0, StandardItem {
                label: format!("immota: {state} (open dashboard)"),
                activate: Box::new(|_| { let _ = Command::new("xdg-open").arg("http://127.0.0.1:8085").spawn(); }),
                ..Default::default()
            }.into());
        }
        items
    }
}

fn spawn_tray_instance(unread: &Arc<Mutex<usize>>, summary: &Arc<Mutex<String>>, immota: &Arc<Mutex<Option<&'static str>>>, paths: &Paths) -> Option<ksni::blocking::Handle<LssTray>> {
    LssTray {
        unread_count: Arc::clone(unread),
        latest_summary: Arc::clone(summary),
        paths: paths.clone(),
        immota: Arc::clone(immota),
    }.spawn().ok()
}

pub fn run_tray(paths: Paths) -> Result<()> {
    let unread_count = Arc::new(Mutex::new(0usize));
    let latest_summary = Arc::new(Mutex::new(String::new()));

    let immota = Arc::new(Mutex::new(immota_status(&paths)));
    let mut tick = 0u32;

    // Try registering immediately if a native StatusNotifierWatcher (KDE/Waybar/Xfce) is active
    let mut handle = spawn_tray_instance(&unread_count, &latest_summary, &immota, &paths);
    // No native watcher (Openbox and friends): bridge through snixembed and keep it
    // running, so the icon is there all the time and not only during alerts.
    if handle.is_none() && Command::new("snixembed").spawn().is_ok() {
        thread::sleep(Duration::from_millis(500));
        handle = spawn_tray_instance(&unread_count, &latest_summary, &immota, &paths);
    }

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

        if handle.is_none() {
            handle = spawn_tray_instance(&unread_count, &latest_summary, &immota, &paths);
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
        tick = tick.wrapping_add(1);
        if tick % 5 == 0 {
            let state = immota_status(&paths);
            let changed = std::mem::replace(&mut *immota.lock().unwrap(), state) != state;
            if let (true, Some(h)) = (changed, handle.as_ref()) {
                h.update(|_| {});
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}
