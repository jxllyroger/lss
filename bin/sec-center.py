#!/usr/bin/env python3
import os
import subprocess
import tempfile
import threading
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib

HOME = os.path.expanduser("~")
YARA_DIR = os.path.join(HOME, ".local/share/yara")
LOCAL_YAR = os.path.join(YARA_DIR, "local_guard.yar")
COMBINED_YARAC = os.path.join(YARA_DIR, "combined.yarac")
QUAR_DIR = os.path.join(HOME, ".local/share/dl-guard-quarantine")
CONF_DIR = os.path.join(HOME, ".config/linux-sec-suite")
SOURCES_FILE = os.path.join(CONF_DIR, "yara-sources.txt")
PERSIST_PATH = os.path.join(HOME, ".config/systemd/user/persistence-guard.path")
SWEEP_TIMER = os.path.join(HOME, ".config/systemd/user/yara-sweep.timer")


class SecCenter(Gtk.Window):
    def __init__(self):
        super().__init__(title="Security Control Center")
        self.set_default_size(760, 520)
        self.set_position(Gtk.WindowPosition.CENTER)

        os.makedirs(CONF_DIR, exist_ok=True)
        if not os.path.exists(SOURCES_FILE):
            with open(SOURCES_FILE, "w") as f:
                f.write("https://api.github.com/repos/YARAHQ/yara-forge/releases/latest|core.*\.zip\n")

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=10)
        self.add(vbox)

        self.notebook = Gtk.Notebook()
        vbox.pack_start(self.notebook, True, True, 0)

        self.status_bar = Gtk.Label(label="Ready", xalign=0)
        vbox.pack_start(self.status_bar, False, False, 0)

        self.build_dashboard_tab()
        self.build_ufw_tab()
        self.build_yara_tab()
        self.build_settings_tab()
        self.refresh_all()

    def run_sudo(self, shell_cmd, done_msg, callback=None):
        self.run_bg(["x-terminal-emulator", "-e", "bash", "-c", f"{shell_cmd}; sleep 0.5"], done_msg, callback)

    def set_status(self, msg):
        GLib.idle_add(self.status_bar.set_text, msg)

    def run_bg(self, cmd, done_msg, callback=None):
        self.set_status("Running...")

        def worker():
            res = subprocess.run(cmd, text=True, capture_output=True)
            out = (res.stdout + "\n" + res.stderr).strip()
            self.set_status(done_msg if res.returncode == 0 else f"Error: {out[:120]}")
            if callback:
                GLib.idle_add(callback, res.returncode, out)

        threading.Thread(target=worker, daemon=True).start()

    # ---------------- TAB 1: DASHBOARD & SCANS ----------------
    def build_dashboard_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=12)

        lbl = Gtk.Label(xalign=0)
        lbl.set_markup("<b>Active Protection Layers</b>")
        box.pack_start(lbl, False, False, 0)

        self.status_grid = Gtk.Grid(column_spacing=16, row_spacing=6, margin_left=8)
        box.pack_start(self.status_grid, False, False, 0)

        box.pack_start(Gtk.Separator(), False, False, 4)

        lbl_act = Gtk.Label(xalign=0)
        lbl_act.set_markup("<b>Manual Scans &amp; Quick Actions</b>")
        box.pack_start(lbl_act, False, False, 0)

        btn_grid = Gtk.Grid(column_spacing=10, row_spacing=10, margin_left=8)
        actions = [
            ("Run Incremental YARA Sweep", lambda *_: self.run_bg(
                ["systemctl", "--user", "start", "yara-sweep.service"], "YARA sweep completed.")),
            ("Update & Recompile YARA Rules", lambda *_: self.run_bg(
                [os.path.join(HOME, ".local/bin/update-yara-rules.sh")], "YARA rules updated.", lambda *_: self.refresh_all())),
            ("Run rkhunter Check Now", lambda *_: self.run_bg(
                ["x-terminal-emulator", "-e", "sudo", "systemctl", "start", "rkhunter-alert.service"], "rkhunter check finished.")),
            ("Open Quarantine Folder", lambda *_: subprocess.Popen(["xdg-open", QUAR_DIR])),
            ("Refresh Status", lambda *_: self.refresh_all()),
            ("Check for Suite Updates", self.check_suite_update),
            ("Run CVE Security Audit", self.run_cve_audit),
        ]
        for idx, (text, handler) in enumerate(actions):
            b = Gtk.Button(label=text)
            b.connect("clicked", handler)
            btn_grid.attach(b, idx % 2, idx // 2, 1, 1)

        box.pack_start(btn_grid, False, False, 0)
        self.notebook.append_page(box, Gtk.Label(label="Dashboard & Scans"))

    def run_cve_audit(self, _btn):
        def on_cve(rc, out):
            self.set_status(out)
            dlg = Gtk.MessageDialog(transient_for=self, flags=0,
                message_type=Gtk.MessageType.WARNING if out.startswith("CVE_HITS") else Gtk.MessageType.INFO,
                buttons=Gtk.ButtonsType.OK, text=f"CVE Security Audit Result:\n\n{out}")
            dlg.run()
            dlg.destroy()
        self.run_bg([os.path.join(HOME, ".local/bin/cve-check.sh"), "--alert"], "CVE audit complete.", on_cve)

    def check_suite_update(self, _btn):
        def on_checked(rc, out):
            if rc == 0:
                self.set_status(out)
            if rc == 0 and out.startswith("UPDATE_AVAILABLE"):
                dlg = Gtk.MessageDialog(
                    transient_for=self, flags=0,
                    message_type=Gtk.MessageType.QUESTION,
                    buttons=Gtk.ButtonsType.YES_NO,
                    text=f"Suite {out}\n\nDownload and install the latest version now?"
                )
                resp = dlg.run()
                dlg.destroy()
                if resp == Gtk.ResponseType.YES:
                    self.run_bg([os.path.join(HOME, ".local/bin/lss-update.sh"), "--apply"],
                                "Suite updated! Restart Security Center to load changes.",
                                lambda *_: self.refresh_all())
        self.run_bg([os.path.join(HOME, ".local/bin/lss-update.sh"), "--check"], "Version check complete.", on_checked)

    def refresh_dashboard(self):
        for child in self.status_grid.get_children():
            self.status_grid.remove(child)

        checks = [
            ("Download Guard (~/Downloads)", ["systemctl", "--user", "is-active", "dl-guard.path"]),
            ("Persistence Watcher", ["systemctl", "--user", "is-active", "persistence-guard.path"]),
            ("Weekly YARA Sweep Timer", ["systemctl", "--user", "is-active", "yara-sweep.timer"]),
            ("Weekly YARA Update Timer", ["systemctl", "--user", "is-active", "yara-update.timer"]),
            ("Weekly rkhunter Timer", ["systemctl", "is-active", "rkhunter-alert.timer"]),
            ("Daily APT Update Timer", ["systemctl", "is-active", "apt-tray-check.timer"]),
            ("Auth & UFW Scan Watcher", ["systemctl", "is-active", "sec-log-watch.timer"]),
        ]
        for row, (name, cmd) in enumerate(checks):
            res = subprocess.run(cmd, text=True, capture_output=True)
            active = res.stdout.strip() == "active"
            lbl_n = Gtk.Label(label=name, xalign=0)
            lbl_s = Gtk.Label(xalign=0)
            lbl_s.set_markup(
                "<span foreground='#4ade80'><b>ACTIVE</b></span>"
                if active
                else "<span foreground='#f87171'><b>INACTIVE</b></span>"
            )
            self.status_grid.attach(lbl_n, 0, row, 1, 1)
            self.status_grid.attach(lbl_s, 1, row, 1, 1)
        self.status_grid.show_all()

    # ---------------- TAB 2: FIREWALL (UFW) ----------------
    def build_ufw_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)

        top = Gtk.Box(spacing=8)
        btn_ref = Gtk.Button(label="Load UFW Status")
        btn_ref.connect("clicked", lambda *_: self.load_ufw())
        btn_on = Gtk.Button(label="Enable UFW")
        btn_on.connect("clicked", lambda *_: self.run_bg(["x-terminal-emulator", "-e", "sudo", "ufw", "--force", "enable"], "UFW enabled.", lambda *_: self.load_ufw()))
        btn_off = Gtk.Button(label="Disable UFW")
        btn_off.connect("clicked", lambda *_: self.run_bg(["x-terminal-emulator", "-e", "sudo", "ufw", "disable"], "UFW disabled.", lambda *_: self.load_ufw()))
        btn_strict = Gtk.Button(label="Preset: Strict Outbound")
        btn_strict.connect("clicked", self.apply_strict_outbound)
        btn_open_out = Gtk.Button(label="Preset: Allow Outbound")
        btn_open_out.connect("clicked", lambda *_: self.run_bg(["x-terminal-emulator", "-e", "sudo", "ufw", "default", "allow", "outgoing"], "Outgoing allowed.", lambda *_: self.load_ufw()))

        for w in (btn_ref, btn_on, btn_off, btn_strict, btn_open_out):
            top.pack_start(w, False, False, 0)
        box.pack_start(top, False, False, 0)

        rule_bar = Gtk.Box(spacing=6)
        self.ufw_action = Gtk.ComboBoxText()
        for opt in ("allow", "deny", "limit"):
            self.ufw_action.append_text(opt)
        self.ufw_action.set_active(0)

        self.ufw_dir = Gtk.ComboBoxText()
        for opt in ("in", "out"):
            self.ufw_dir.append_text(opt)
        self.ufw_dir.set_active(0)

        self.ufw_port = Gtk.Entry(placeholder_text="Port/proto (e.g. 22/tcp or 443)")
        btn_add = Gtk.Button(label="Add Rule")
        btn_add.connect("clicked", self.add_ufw_rule)

        self.ufw_del_num = Gtk.Entry(placeholder_text="Rule #")
        self.ufw_del_num.set_width_chars(6)
        btn_del = Gtk.Button(label="Delete #")
        btn_del.connect("clicked", self.del_ufw_rule)

        for w in (self.ufw_action, self.ufw_dir, self.ufw_port, btn_add, Gtk.Separator(orientation=Gtk.Orientation.VERTICAL), self.ufw_del_num, btn_del):
            rule_bar.pack_start(w, False, False, 0)
        box.pack_start(rule_bar, False, False, 0)

        self.ufw_view = Gtk.TextView(editable=False, monospace=True)
        self.ufw_view.get_buffer().set_text("Click 'Load UFW Status' to view active firewall rules.")
        sw = Gtk.ScrolledWindow()
        sw.add(self.ufw_view)
        box.pack_start(sw, True, True, 0)

        self.notebook.append_page(box, Gtk.Label(label="Firewall (UFW)"))

    def load_ufw(self):
        if subprocess.run(["sudo", "-n", "true"], stderr=subprocess.DEVNULL).returncode == 0:
            self.run_bg(["sudo", "ufw", "status", "numbered"], "UFW rules loaded.",
                        lambda _rc, out: self.ufw_view.get_buffer().set_text(out))
        else:
            fd, tmp = tempfile.mkstemp(prefix="lss_ufw_", suffix=".txt")
            os.close(fd)
            cmd = ["x-terminal-emulator", "-e", "bash", "-c", f"sudo ufw status numbered > {tmp}"]
            def on_done(_rc, _out):
                try:
                    if os.path.exists(tmp):
                        with open(tmp) as f:
                            self.ufw_view.get_buffer().set_text(f.read())
                finally:
                    if os.path.exists(tmp):
                        os.remove(tmp)
            self.run_bg(cmd, "UFW rules loaded.", on_done)

    def add_ufw_rule(self, _btn):
        act = self.ufw_action.get_active_text()
        direction = self.ufw_dir.get_active_text()
        port = self.ufw_port.get_text().strip()
        if not port:
            return
        self.ufw_port.set_text("")
        self.run_bg(["x-terminal-emulator", "-e", "sudo", "ufw", act, direction, port], f"Added UFW rule: {act} {direction} {port}", lambda *_: self.load_ufw())

    def del_ufw_rule(self, _btn):
        num = self.ufw_del_num.get_text().strip()
        if not num.isdigit():
            return
        self.ufw_del_num.set_text("")
        self.run_bg(["x-terminal-emulator", "-e", "sudo", "ufw", "--force", "delete", num], f"Deleted UFW rule #{num}", lambda *_: self.load_ufw())

    def apply_strict_outbound(self, _btn):
        cmd = ["x-terminal-emulator", "-e", "sudo", "bash",
            "-c",
            "ufw default deny outgoing && ufw allow out 53 && ufw allow out 80/tcp && ufw allow out 443/tcp && ufw allow out 443/udp && ufw allow out 123/udp && ufw allow out 22/tcp",
        ]
        self.run_bg(cmd, "Applied strict outbound UFW policy.", lambda *_: self.load_ufw())

    # ---------------- TAB 3: YARA SOURCES & RULES ----------------
    def build_yara_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)

        lbl_src = Gtk.Label(xalign=0)
        lbl_src.set_markup("<b>YARA Rule Feeds</b> <small>(Raw .yar URL or GitHub API URL|regex)</small>")
        box.pack_start(lbl_src, False, False, 0)

        self.src_view = Gtk.TextView(monospace=True)
        sw_src = Gtk.ScrolledWindow()
        sw_src.set_min_content_height(90)
        sw_src.add(self.src_view)
        box.pack_start(sw_src, False, True, 0)

        lbl_loc = Gtk.Label(xalign=0)
        lbl_loc.set_markup("<b>Custom Local Rules (~/.local/share/yara/local_guard.yar)</b>")
        box.pack_start(lbl_loc, False, False, 0)

        self.yar_view = Gtk.TextView(monospace=True)
        sw_yar = Gtk.ScrolledWindow()
        sw_yar.add(self.yar_view)
        box.pack_start(sw_yar, True, True, 0)

        btn_bar = Gtk.Box(spacing=8)
        btn_save = Gtk.Button(label="Save & Recompile Rules")
        btn_save.connect("clicked", self.save_yara)
        btn_pull = Gtk.Button(label="Pull Remote Feeds Now")
        btn_pull.connect("clicked", self.pull_yara_feeds)
        btn_bar.pack_start(btn_save, False, False, 0)
        btn_bar.pack_start(btn_pull, False, False, 0)
        box.pack_start(btn_bar, False, False, 0)

        self.notebook.append_page(box, Gtk.Label(label="YARA Rules"))

    def load_yara_files(self):
        if os.path.exists(SOURCES_FILE):
            with open(SOURCES_FILE) as f:
                self.src_view.get_buffer().set_text(f.read())
        if os.path.exists(LOCAL_YAR):
            with open(LOCAL_YAR) as f:
                self.yar_view.get_buffer().set_text(f.read())

    def save_yara(self, _btn):
        sb = self.src_view.get_buffer()
        with open(SOURCES_FILE, "w") as f:
            f.write(sb.get_text(sb.get_start_iter(), sb.get_end_iter(), True).strip() + "\n")

        yb = self.yar_view.get_buffer()
        os.makedirs(YARA_DIR, exist_ok=True)
        with open(LOCAL_YAR, "w") as f:
            f.write(yb.get_text(yb.get_start_iter(), yb.get_end_iter(), True))

        feeds_dir = os.path.join(YARA_DIR, "feeds")
        feeds = [os.path.join(feeds_dir, x) for x in os.listdir(feeds_dir)] if os.path.isdir(feeds_dir) else []
        cmd = ["yarac", "-w", LOCAL_YAR] + feeds + [COMBINED_YARAC]
        self.run_bg(cmd, "Saved and recompiled YARA rules successfully!")

    def pull_yara_feeds(self, _btn):
        self.save_yara(None)
        self.run_bg([os.path.join(HOME, ".local/bin/update-yara-rules.sh")], "Fetched and compiled all YARA feeds.")

    # ---------------- TAB 4: SCHEDULES & WATCHERS ----------------
    def build_settings_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=12)

        lbl_sched = Gtk.Label(xalign=0)
        lbl_sched.set_markup("<b>Incremental YARA Sweep Schedule</b>")
        box.pack_start(lbl_sched, False, False, 0)

        sched_row = Gtk.Box(spacing=8, margin_left=8)
        self.sweep_combo = Gtk.ComboBoxText()
        self.sched_map = {
            "Daily (00:15)": "*-*-* 00:15:00",
            "Weekly (Mon 00:15)": "Mon *-*-* 00:15:00",
            "Monthly (1st 00:15)": "*-*-01 00:15:00",
        }
        for label in self.sched_map:
            self.sweep_combo.append_text(label)
        self.sweep_combo.set_active(1)
        btn_apply_sched = Gtk.Button(label="Apply Schedule")
        btn_apply_sched.connect("clicked", self.apply_sweep_schedule)
        sched_row.pack_start(self.sweep_combo, False, False, 0)
        sched_row.pack_start(btn_apply_sched, False, False, 0)
        box.pack_start(sched_row, False, False, 0)

        box.pack_start(Gtk.Separator(), False, False, 4)

        lbl_watch = Gtk.Label(xalign=0)
        lbl_watch.set_markup("<b>Watched Persistence Paths (~/.config/systemd/user/persistence-guard.path)</b>")
        box.pack_start(lbl_watch, False, False, 0)

        self.watch_view = Gtk.TextView(monospace=True)
        sw = Gtk.ScrolledWindow()
        sw.add(self.watch_view)
        box.pack_start(sw, True, True, 0)

        btn_save_watch = Gtk.Button(label="Save Watched Paths & Reload Daemon")
        btn_save_watch.connect("clicked", self.save_watched_paths)
        box.pack_start(btn_save_watch, False, False, 0)

        self.notebook.append_page(box, Gtk.Label(label="Schedules & Watchers"))

    def load_settings(self):
        if os.path.exists(PERSIST_PATH):
            paths = []
            with open(PERSIST_PATH) as f:
                for line in f:
                    if line.startswith("PathChanged="):
                        paths.append(line.strip().split("=", 1)[1])
            self.watch_view.get_buffer().set_text("\n".join(paths))

    def apply_sweep_schedule(self, _btn):
        choice = self.sweep_combo.get_active_text()
        cal = self.sched_map.get(choice, "Mon *-*-* 00:15:00")
        content = f"""[Unit]
Description=Run incremental YARA sweep on schedule

[Timer]
OnCalendar={cal}
Persistent=true

[Install]
WantedBy=timers.target
"""
        os.makedirs(os.path.dirname(SWEEP_TIMER), exist_ok=True)
        with open(SWEEP_TIMER, "w") as f:
            f.write(content)
        self.run_bg(["systemctl", "--user", "daemon-reload"], f"Sweep schedule set to {choice}.")

    def save_watched_paths(self, _btn):
        wb = self.watch_view.get_buffer()
        lines = [l.strip() for l in wb.get_text(wb.get_start_iter(), wb.get_end_iter(), True).splitlines() if l.strip()]
        path_entries = "\n".join(f"PathChanged={p}" for p in lines)
        content = f"""[Unit]
Description=Watch startup, SSH keys, and browser extensions for changes

[Path]
{path_entries}

[Install]
WantedBy=default.target
"""
        with open(PERSIST_PATH, "w") as f:
            f.write(content)
        self.run_bg(
            ["bash", "-c", "systemctl --user daemon-reload && systemctl --user restart persistence-guard.path"],
            "Watched persistence paths updated.",
        )

    def refresh_all(self):
        self.refresh_dashboard()
        self.load_yara_files()
        self.load_settings()


if __name__ == "__main__":
    win = SecCenter()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()
