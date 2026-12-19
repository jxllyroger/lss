#!/usr/bin/env python3
import os, re, json, shlex, shutil, subprocess, warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib

LOG_FILE = os.path.expanduser("~/.local/state/dl-guard.log")
ACK_FILE = os.path.expanduser("~/.local/state/trayalerts.ack")
QUAR_DIR = os.path.expanduser("~/.local/share/dl-guard-quarantine")

class TrayAlerts:
    def __init__(self):
        self.icon = Gtk.StatusIcon()
        self.icon.set_from_icon_name("dialog-warning")
        self.icon.set_visible(False)
        self.icon.connect("activate", self.on_click)
        self.win = None
        self.items = []
        self.last_offset = self.get_ack_offset()
        GLib.timeout_add_seconds(2, self.poll_alerts)

    def get_ack_offset(self):
        try:
            with open(ACK_FILE) as f:
                return int(f.read().strip() or 0)
        except Exception:
            return 0

    def save_ack_offset(self, offset):
        os.makedirs(os.path.dirname(ACK_FILE), exist_ok=True)
        with open(ACK_FILE, "w") as f:
            f.write(str(offset))

    def poll_alerts(self):
        if os.path.exists(LOG_FILE):
            size = os.path.getsize(LOG_FILE)
            if size < self.last_offset:
                self.last_offset = 0
            if size > self.last_offset:
                with open(LOG_FILE, "r", errors="replace") as f:
                    f.seek(self.last_offset)
                    for line in f:
                        line = line.strip()
                        if any(k in line for k in ("QUARANTINED", "ALERT", "WARN")):
                            parts = line.split(" ", 2)
                            ts = parts[0].strip("[]") if parts else ""
                            tag = parts[1] if len(parts) > 1 else "ALERT"
                            detail = parts[2] if len(parts) > 2 else line
                            action = "quarantine" if "QUARANTINED" in line else ("lss_update" if "LSS-UPDATE" in line else ("usb_trust" if tag == "USB" else ("updates" if detail.startswith("UPDATES ") else None)))
                            title = "Security Suite Update Available" if action == "lss_update" else ("System Updates Available" if action == "updates" else f"Security / System ({tag})")
                            self.items.insert(0, {
                                "tag": tag,
                                "title": title,
                                "body": detail,
                                "time": ts,
                                "action": action
                            })
                self.last_offset = size
                self.save_ack_offset(size)

        self.sync_dunst()
        if self.items:
            self.icon.set_tooltip_text(f"! {len(self.items)} unread alert(s)")
            self.icon.set_visible(True)
        else:
            self.icon.set_visible(False)
        return True

    def sync_dunst(self):
        if not shutil.which("dunstctl"):
            return
        try:
            out = subprocess.check_output(["dunstctl", "history"], text=True)
            data = json.loads(out).get("data", [[]])[0]
            seen = {(i["title"], i["body"]) for i in self.items}
            for m in data:
                summary = m['summary']['data']
                if summary.startswith("Download Guard:"):
                    continue
                title = f"[{m['appname']['data']}] {summary}"
                body = m["body"]["data"].replace("\n", " ").strip()
                if (title, body) not in seen:
                    self.items.append({
                        "tag": "NOTIFY",
                        "title": title,
                        "body": body,
                        "time": "Desktop",
                        "action": "quarantine" if "Quarantined!" in title else None
                    })
        except Exception:
            pass

    def trust_usb(self, item, row):
        m = re.search(r"\(([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\)", item["body"])
        if not m:
            return
        vid_pid = m.group(1).lower()
        clean_label = re.sub(r"[\r\n]+", " ", item["body"].split("(")[0]).strip()
        entry = shlex.quote(f"{vid_pid} # {clean_label}")
        vp_q = shlex.quote(vid_pid)
        shell_cmd = f"sudo mkdir -p /etc/linux-sec-suite && sudo touch /etc/linux-sec-suite/usb-whitelist.conf && grep -qF {vp_q} /etc/linux-sec-suite/usb-whitelist.conf || printf '%s\n' {entry} | sudo tee -a /etc/linux-sec-suite/usb-whitelist.conf >/dev/null"
        if subprocess.run(["sudo", "-n", "true"], stderr=subprocess.DEVNULL).returncode == 0:
            subprocess.run(["bash", "-c", shell_cmd])
        else:
            subprocess.Popen(["x-terminal-emulator", "-e", "bash", "-c", shell_cmd])
        self.dismiss_one(item, row)

    def handle_card_click(self, item, row):
        act = item.get("action")
        if act == "quarantine":
            os.makedirs(QUAR_DIR, exist_ok=True)
            subprocess.Popen(["xdg-open", QUAR_DIR], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif act == "updates":
            cmd = "if command -v apt >/dev/null; then sudo apt update && sudo apt upgrade; elif command -v dnf >/dev/null; then sudo dnf upgrade; elif command -v pacman >/dev/null; then sudo pacman -Syu; fi; echo ''; read -rp 'Done. Press Enter to close...'"
            subprocess.Popen(["x-terminal-emulator", "-e", "bash", "-c", cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.dismiss_one(item, row)
        elif act == "lss_update":
            subprocess.Popen([os.path.expanduser("~/.local/bin/lss-update.sh"), "--apply"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.dismiss_one(item, row)

    def dismiss_one(self, item, row):
        if item in self.items:
            self.items.remove(item)
        row.destroy()
        if not self.items:
            if shutil.which("dunstctl"): subprocess.run(["dunstctl", "history-clear"], stderr=subprocess.DEVNULL)
            self.icon.set_visible(False)
            if self.win:
                self.win.destroy()

    def clear_all(self, _btn=None):
        self.items.clear()
        if shutil.which("dunstctl"): subprocess.run(["dunstctl", "history-clear"], stderr=subprocess.DEVNULL)
        self.icon.set_visible(False)
        if self.win:
            self.win.destroy()

    def on_click(self, _icon):
        if self.win:
            self.win.present()
            return
        self.sync_dunst()
        self.win = Gtk.Window(title=f"Alert Center ({len(self.items)})")
        self.win.set_default_size(620, 380)
        self.win.set_position(Gtk.WindowPosition.CENTER)
        self.win.connect("destroy", lambda *_: setattr(self, "win", None))

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=10)
        self.win.add(outer)

        listbox = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        scroll = Gtk.ScrolledWindow()
        scroll.add(listbox)
        outer.pack_start(scroll, True, True, 0)

        for item in list(self.items):
            row = Gtk.ListBoxRow()
            card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10, margin=8)

            ebox = Gtk.EventBox()
            text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            act = item.get("action")
            hint = "  <i>(Click to open quarantine)</i>" if act == "quarantine" else ("  <i>(Click to update suite)</i>" if act == "lss_update" else ("  <i>(Click to run system upgrade)</i>" if act == "updates" else ""))

            lbl_title = Gtk.Label(xalign=0)
            lbl_title.set_markup(f"<b>{GLib.markup_escape_text(item['title'])}</b>  <small>({GLib.markup_escape_text(item['time'])})</small>{hint}")
            lbl_body = Gtk.Label(label=item["body"], xalign=0, wrap=True, max_width_chars=64)

            text_box.pack_start(lbl_title, False, False, 0)
            text_box.pack_start(lbl_body, False, False, 0)
            ebox.add(text_box)

            if act:
                ebox.connect("realize", lambda w: w.get_window().set_cursor(Gdk.Cursor.new_from_name(w.get_display(), "pointer")))
                ebox.connect("button-press-event", lambda _w, _e, it=item, rw=row: self.handle_card_click(it, rw))

            btn_x = Gtk.Button(label="✕")
            btn_x.set_valign(Gtk.Align.CENTER)
            btn_x.connect("clicked", lambda _b, it=item, rw=row: self.dismiss_one(it, rw))

            card.pack_start(ebox, True, True, 0)
            card.pack_end(btn_x, False, False, 0)

            if act == "usb_trust":
                btn_trust = Gtk.Button(label="Trust USB")
                btn_trust.set_valign(Gtk.Align.CENTER)
                btn_trust.connect("clicked", lambda _b, it=item, rw=row: self.trust_usb(it, rw))
                card.pack_end(btn_trust, False, False, 0)
            row.add(card)
            listbox.add(row)

        footer = Gtk.Box(spacing=8)
        btn_center = Gtk.Button(label="Security Center")
        btn_center.connect("clicked", lambda *_: subprocess.Popen([os.path.expanduser("~/.local/bin/sec-center.py")]))
        footer.pack_start(btn_center, False, False, 0)
        btn_quar = Gtk.Button(label="Open Quarantine")
        btn_quar.connect("clicked", lambda *_: subprocess.Popen(["xdg-open", QUAR_DIR]))
        btn_clear = Gtk.Button(label="Clear All (!)")
        btn_clear.connect("clicked", self.clear_all)
        btn_close = Gtk.Button(label="Close")
        btn_close.connect("clicked", lambda *_: self.win.destroy())
        footer.pack_start(btn_quar, False, False, 0)
        footer.pack_end(btn_close, False, False, 0)
        footer.pack_end(btn_clear, False, False, 0)
        outer.pack_start(footer, False, False, 0)

        self.win.show_all()

if __name__ == "__main__":
    TrayAlerts()
    Gtk.main()
