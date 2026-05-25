#!/usr/bin/env python3
"""
gui.py — Ransom Shield Desktop GUI v3
--------------------------------------
Project: Ransom Shield - Intelligent Ransomware Detection
College: LBS College of Engineering | BTech IT

Usage:
    python3 gui.py

Requirements:
    sudo apt install python3-tk
"""

import json
import os
import queue
import shutil
import signal
import subprocess
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import font as tkfont
from tkinter import messagebox, scrolledtext, simpledialog, ttk

# ── Paths ──────────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).resolve().parent
MONITOR_PY = BASE_DIR / "ransom_shield.py"
SIM_PY     = BASE_DIR / "sandbox" / "simulator.py"
LOGS_DIR   = BASE_DIR / "logs"

# ── Colour palette ─────────────────────────────────────────────────────────────
BG         = "#0d1117"
BG2        = "#161b22"
BG3        = "#21262d"
BG4        = "#1c2128"
ACCENT     = "#00d4ff"
ACCENT2    = "#7c3aed"
THREAT_COL = "#ff4444"
WARN_COL   = "#ffaa00"
CLEAN_COL  = "#22c55e"
TEXT       = "#e6edf3"
TEXT_DIM   = "#7d8590"
BORDER     = "#30363d"
HIGHLIGHT  = "#2d333b"
CARD_BG    = "#1a2030"


# ─────────────────────────────────────────────────────────────────────────────
# Helper: rounded-corner card frame (simulated via nested frames + border)
# ─────────────────────────────────────────────────────────────────────────────

def _make_card(parent, title="", bg=BG2, border_color=BORDER, pady=6):
    outer = tk.Frame(parent, bg=border_color)
    outer.pack(fill="x", pady=(0, pady))
    inner = tk.Frame(outer, bg=bg)
    inner.pack(fill="x", padx=1, pady=1)
    if title:
        hdr = tk.Frame(inner, bg=bg)
        hdr.pack(fill="x", padx=10, pady=(7, 0))
        tk.Label(hdr, text=title.upper(), font=("Courier", 8, "bold"),
                 bg=bg, fg=TEXT_DIM).pack(side="left")
        tk.Frame(inner, bg=BORDER, height=1).pack(fill="x", padx=10, pady=(4, 0))
    body = tk.Frame(inner, bg=bg)
    body.pack(fill="x", padx=10, pady=8)
    return body


class RansomShieldGUI:

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Ransom Shield  —  Intelligent Ransomware Detection")
        self.root.geometry("1280x800")
        self.root.minsize(1000, 660)
        self.root.configure(bg=BG)

        # Process handles
        self.monitor_proc  = None
        self.sim_proc      = None
        self.running       = False
        self.event_queue   = queue.Queue()
        self.log_stop      = threading.Event()
        self._seen_pids    = set()
        self._monitor_tail = []

        # Dedup: track last alert per pid to avoid double-counting
        self._last_alert   = {}   # pid → (level, timestamp)

        # Counters
        self.threat_count  = tk.IntVar(value=0)
        self.warn_count    = tk.IntVar(value=0)
        self.pid_count     = tk.IntVar(value=0)
        self.uptime_str    = tk.StringVar(value="--:--:--")
        self._start_time   = None

        self._build_fonts()
        self._build_ui()
        self._start_queue_poll()
        self._start_uptime_timer()
        self._check_monitor_alive()

    # ── Fonts ──────────────────────────────────────────────────────────────────

    def _build_fonts(self):
        self.font_title   = tkfont.Font(family="Courier", size=16, weight="bold")
        self.font_heading = tkfont.Font(family="Courier", size=10, weight="bold")
        self.font_body    = tkfont.Font(family="Courier", size=10)
        self.font_small   = tkfont.Font(family="Courier", size=9)
        self.font_counter = tkfont.Font(family="Courier", size=24, weight="bold")
        self.font_btn     = tkfont.Font(family="Courier", size=10, weight="bold")
        self.font_mono    = tkfont.Font(family="Courier", size=9)

    # ── UI ─────────────────────────────────────────────────────────────────────

    def _build_ui(self):
        self._build_topbar()

        # Main split: left sidebar + right tabbed content
        main = tk.Frame(self.root, bg=BG)
        main.pack(fill="both", expand=True, padx=10, pady=(6, 4))

        left = tk.Frame(main, bg=BG, width=260)
        left.pack(side="left", fill="y", padx=(0, 8))
        left.pack_propagate(False)

        right = tk.Frame(main, bg=BG)
        right.pack(side="left", fill="both", expand=True)

        self._build_sidebar(left)
        self._build_tabs(right)
        self._build_statusbar()

    def _build_topbar(self):
        bar = tk.Frame(self.root, bg=BG2, height=56)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        # Left: logo + subtitle
        tk.Label(bar, text="⚔ RANSOM SHIELD",
                 font=self.font_title, bg=BG2, fg=ACCENT
                 ).pack(side="left", padx=18, pady=8)
        tk.Label(bar, text="Intelligent Ransomware Detection  ·  LBS College of Engineering  ·  BTech IT",
                 font=self.font_small, bg=BG2, fg=TEXT_DIM
                 ).pack(side="left")

        # Right: status pill
        pill = tk.Frame(bar, bg=BG3, padx=12, pady=4)
        pill.pack(side="right", padx=14, pady=10)
        self.status_dot = tk.Label(pill, text="●", font=self.font_small, bg=BG3, fg=TEXT_DIM)
        self.status_dot.pack(side="left")
        self.status_lbl = tk.Label(pill, text=" INACTIVE",
                                   font=tkfont.Font(family="Courier", size=9, weight="bold"),
                                   bg=BG3, fg=TEXT_DIM)
        self.status_lbl.pack(side="left")

        # Uptime label
        tk.Label(bar, text="Uptime:", font=self.font_small, bg=BG2, fg=TEXT_DIM
                 ).pack(side="right", padx=(0, 4))
        tk.Label(bar, textvariable=self.uptime_str,
                 font=self.font_small, bg=BG2, fg=ACCENT
                 ).pack(side="right")

    def _build_sidebar(self, parent):
        self._build_controls(parent)
        self._build_stats(parent)
        self._build_sim_panel(parent)

    def _card(self, parent, title, pady_bottom=8):
        wrap = tk.Frame(parent, bg=BORDER)
        wrap.pack(fill="x", pady=(0, pady_bottom))
        inner = tk.Frame(wrap, bg=BG2)
        inner.pack(fill="x", padx=1, pady=1)
        hdr = tk.Frame(inner, bg=BG2)
        hdr.pack(fill="x", padx=10, pady=(8, 0))
        tk.Label(hdr, text=title, font=self.font_small,
                 bg=BG2, fg=TEXT_DIM).pack(side="left")
        tk.Frame(inner, bg=BORDER, height=1).pack(fill="x", padx=10, pady=(4, 0))
        body = tk.Frame(inner, bg=BG2)
        body.pack(fill="x", padx=10, pady=8)
        return body

    def _build_controls(self, parent):
        card = self._card(parent, "MONITOR CONTROL")

        self.btn_start = tk.Button(
            card, text="▶  START MONITOR",
            font=self.font_btn, bg=CLEAN_COL, fg="#0a0a0a",
            relief="flat", cursor="hand2", activebackground="#16a34a",
            activeforeground="#0a0a0a",
            command=self._start_monitor, pady=9)
        self.btn_start.pack(fill="x", pady=(0, 5))

        self.btn_stop = tk.Button(
            card, text="■  STOP MONITOR",
            font=self.font_btn, bg=BG3, fg=TEXT_DIM,
            relief="flat", cursor="hand2", state="disabled",
            command=self._stop_monitor, pady=9)
        self.btn_stop.pack(fill="x", pady=(0, 8))

        sep = tk.Frame(card, bg=BORDER, height=1)
        sep.pack(fill="x", pady=(0, 6))

        self.verbose_var = tk.BooleanVar(value=False)
        self._checkbox(card, " Verbose (show all events)", self.verbose_var, TEXT_DIM)

        self.kill_var = tk.BooleanVar(value=False)
        self._checkbox(card, " Kill mode — terminate threats", self.kill_var, THREAT_COL)

    def _checkbox(self, parent, text, var, fg):
        tk.Checkbutton(parent, text=text, variable=var,
                       font=self.font_small, bg=BG2, fg=fg,
                       selectcolor=BG3, activebackground=BG2,
                       activeforeground=fg).pack(anchor="w")

    def _build_stats(self, parent):
        card = self._card(parent, "DETECTION STATS")

        grid = tk.Frame(card, bg=BG2)
        grid.pack(fill="x")
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        def stat_cell(row, col, label, var, color):
            cell = tk.Frame(grid, bg=BG3, padx=6, pady=8)
            cell.grid(row=row, column=col, padx=2, pady=2, sticky="ew")
            tk.Label(cell, textvariable=var, font=self.font_counter,
                     bg=BG3, fg=color).pack()
            tk.Label(cell, text=label, font=self.font_small,
                     bg=BG3, fg=TEXT_DIM).pack()

        stat_cell(0, 0, "THREATS",   self.threat_count, THREAT_COL)
        stat_cell(0, 1, "WARNINGS",  self.warn_count,   WARN_COL)
        stat_cell(1, 0, "PIDS SEEN", self.pid_count,    ACCENT)

        # Session info cell
        info = tk.Frame(grid, bg=BG3, padx=6, pady=8)
        info.grid(row=1, column=1, padx=2, pady=2, sticky="ew")
        tk.Label(info, text="SESSION", font=self.font_small, bg=BG3, fg=TEXT_DIM).pack()
        self.session_lbl = tk.Label(info, text="inactive",
                                    font=self.font_small, bg=BG3, fg=TEXT_DIM)
        self.session_lbl.pack()

        tk.Button(card, text="Reset", font=self.font_small,
                  bg=BG3, fg=TEXT_DIM, relief="flat", cursor="hand2",
                  command=self._reset_stats).pack(fill="x", pady=(6, 0))

    def _build_sim_panel(self, parent):
        card = self._card(parent, "SANDBOX SIMULATOR", pady_bottom=0)

        tk.Label(card,
                 text="Runs a safe fake ransomware\nattack in a temp folder.",
                 font=self.font_small, bg=BG2, fg=TEXT_DIM,
                 justify="left").pack(anchor="w", pady=(0, 6))

        tk.Label(card, text="Victim files:",
                 font=self.font_small, bg=BG2, fg=TEXT).pack(anchor="w")
        self.sim_files = tk.IntVar(value=80)
        self.sim_count_lbl = tk.Label(card, text="80",
                                      font=self.font_small, bg=BG2, fg=ACCENT)
        self.sim_count_lbl.pack(anchor="e")

        def on_slide(v):
            self.sim_count_lbl.config(text=str(int(float(v))))

        tk.Scale(card, from_=10, to=100, orient="horizontal",
                 variable=self.sim_files, command=on_slide,
                 bg=BG2, fg=TEXT, troughcolor=BG3,
                 highlightbackground=BG2, showvalue=False,
                 font=self.font_small).pack(fill="x")

        self.fast_var = tk.BooleanVar(value=False)
        self._checkbox(card, " Fast mode (no delays)", self.fast_var, TEXT_DIM)

        self.btn_sim = tk.Button(
            card, text="⚡  RUN SIMULATION",
            font=self.font_btn, bg=ACCENT2, fg="white",
            relief="flat", cursor="hand2",
            activebackground="#5b21b6", activeforeground="white",
            command=self._run_simulation, pady=7)
        self.btn_sim.pack(fill="x", pady=(8, 4))

        self.sim_status = tk.Label(card, text="",
                                   font=self.font_small, bg=BG2, fg=TEXT_DIM)
        self.sim_status.pack(anchor="w")

    def _build_tabs(self, parent):
        style = ttk.Style()
        style.theme_use("default")
        style.configure("RS.TNotebook",
                        background=BG, borderwidth=0, tabmargins=0)
        style.configure("RS.TNotebook.Tab",
                        background=BG3, foreground=TEXT_DIM,
                        font=("Courier", 9, "bold"),
                        padding=[14, 6])
        style.map("RS.TNotebook.Tab",
                  background=[("selected", BG2)],
                  foreground=[("selected", ACCENT)])

        self.notebook = ttk.Notebook(parent, style="RS.TNotebook")
        self.notebook.pack(fill="both", expand=True)

        # Tab 1 — Live Alerts
        tab_alerts = tk.Frame(self.notebook, bg=BG2)
        self.notebook.add(tab_alerts, text=" LIVE ALERTS ")
        self._build_alert_feed(tab_alerts)

        # Tab 2 — Log Viewer
        tab_logs = tk.Frame(self.notebook, bg=BG2)
        self.notebook.add(tab_logs, text=" LOG VIEWER ")
        self._build_log_viewer(tab_logs)

        # Tab 3 — About
        tab_about = tk.Frame(self.notebook, bg=BG2)
        self.notebook.add(tab_about, text=" ABOUT ")
        self._build_about(tab_about)

    def _build_alert_feed(self, parent):
        toolbar = tk.Frame(parent, bg=BG2)
        toolbar.pack(fill="x", padx=8, pady=(6, 4))

        tk.Label(toolbar, text="Real-time detection feed",
                 font=self.font_small, bg=BG2, fg=TEXT_DIM).pack(side="left")

        tk.Button(toolbar, text="Clear", font=self.font_small,
                  bg=BG3, fg=TEXT_DIM, relief="flat", cursor="hand2",
                  command=self._clear_alerts).pack(side="right")

        self.alert_log = scrolledtext.ScrolledText(
            parent, font=self.font_body, bg=BG, fg=TEXT,
            insertbackground=ACCENT, selectbackground=ACCENT2,
            relief="flat", bd=0, wrap="word", state="disabled")
        self.alert_log.pack(fill="both", expand=True, padx=4, pady=(0, 4))

        for tag, fg, bold in [
            ("threat",  THREAT_COL, True),
            ("warn",    WARN_COL,   True),
            ("clean",   CLEAN_COL,  False),
            ("info",    ACCENT,     False),
            ("dim",     TEXT_DIM,   False),
            ("reason",  "#8b9ab5",  False),
            ("ts",      "#4a5568",  False),
            ("header",  ACCENT,     True),
        ]:
            f = tkfont.Font(family="Courier", size=10, weight="bold" if bold else "normal")
            self.alert_log.tag_config(tag, foreground=fg, font=f)

        self._alog("  RANSOM SHIELD  —  Live Alert Feed\n", "header")
        self._alog("  Start the monitor, then run the simulation to test.\n\n", "dim")

    def _build_log_viewer(self, parent):
        toolbar = tk.Frame(parent, bg=BG2)
        toolbar.pack(fill="x", padx=8, pady=(6, 4))
        tk.Label(toolbar, text="JSONL log records",
                 font=self.font_small, bg=BG2, fg=TEXT_DIM).pack(side="left")
        tk.Button(toolbar, text="Refresh", font=self.font_small,
                  bg=BG3, fg=TEXT_DIM, relief="flat", cursor="hand2",
                  command=self._refresh_log_viewer).pack(side="right")

        self.log_viewer = scrolledtext.ScrolledText(
            parent, font=self.font_mono, bg=BG, fg=TEXT_DIM,
            relief="flat", bd=0, wrap="none", state="disabled")
        self.log_viewer.pack(fill="both", expand=True, padx=4, pady=(0, 4))

    def _build_about(self, parent):
        f = tk.Frame(parent, bg=BG2)
        f.pack(expand=True)

        info = [
            ("Project",     "Ransom Shield"),
            ("Subtitle",    "Intelligent Ransomware Detection through"),
            ("",            "Real-Time Behavioral Analysis"),
            ("College",     "LBS College of Engineering"),
            ("Department",  "BTech Information Technology"),
            ("",            ""),
            ("Team",        "Abdul Khader A    (KSD22IT001)"),
            ("",            "Devika H          (KSD22IT011)"),
            ("",            "Hanna Fathima     (KSD22IT016)"),
            ("",            "Khadeejath Jumana (KSD22IT021)"),
            ("",            ""),
            ("Guide",       "Dr. Sulphikar A"),
            ("Coordinator", "Dr. Anver S.R"),
            ("",            ""),
            ("Stack",       "eBPF  ·  BCC  ·  Python  ·  scikit-learn"),
            ("Detection",   "Signature + Behavioral + ML (Random Forest)"),
            ("Syscalls",    "openat  write  rename  unlink  connect"),
            ("",            "ftruncate  chmod  mmap  sendfile  clone  kill"),
        ]

        for label, value in info:
            row = tk.Frame(f, bg=BG2)
            row.pack(anchor="w", pady=1)
            if label:
                tk.Label(row, text=f"{label:<14}", font=self.font_small,
                         bg=BG2, fg=TEXT_DIM).pack(side="left")
                tk.Label(row, text=value, font=self.font_small,
                         bg=BG2, fg=TEXT).pack(side="left")
            else:
                tk.Label(row, text=value, font=self.font_small,
                         bg=BG2, fg=TEXT_DIM).pack(side="left", padx=(110, 0))

    def _build_statusbar(self):
        bar = tk.Frame(self.root, bg=BG3, height=22)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        self.statusbar = tk.Label(bar, text="  Ready.",
                                  font=self.font_small, bg=BG3, fg=TEXT_DIM, anchor="w")
        self.statusbar.pack(side="left", fill="x", expand=True, padx=4)
        tk.Label(bar, text="Ransom Shield v2.0  ·  LBS College of Engineering",
                 font=self.font_small, bg=BG3, fg=TEXT_DIM).pack(side="right", padx=8)

    # ── Monitor control ────────────────────────────────────────────────────────

    def _start_monitor(self):
        if self.running:
            return

        monitor_args = ["python3", str(MONITOR_PY)]
        if self.verbose_var.get():
            monitor_args.append("--verbose")
        if self.kill_var.get():
            monitor_args.append("--kill")

        if os.geteuid() == 0:
            self._launch_monitor(monitor_args)
            return

        if not shutil.which("sudo"):
            messagebox.showerror("Error", "sudo not found. Install sudo or run the GUI as root.")
            return

        password = simpledialog.askstring(
            "Administrator Password",
            "Enter your sudo password to start Ransom Shield:",
            show="*",
            parent=self.root,
        )
        if not password:
            self._set_statusbar("Monitor start cancelled.")
            return

        self._set_status("AUTH", WARN_COL)
        self._set_statusbar("Starting monitor with sudo...")
        self._launch_monitor(["sudo", "-k", "-S", "-p", "", "--", *monitor_args],
                             sudo_password=password)

    def _launch_monitor(self, cmd, sudo_password=None):
        if self.running:
            return

        self._monitor_tail.clear()
        try:
            stdin = subprocess.PIPE if sudo_password is not None else None
            self.monitor_proc = subprocess.Popen(
                cmd,
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True, bufsize=1,
                cwd=str(BASE_DIR),
                preexec_fn=os.setsid)   # create process group for clean kill
        except FileNotFoundError:
            messagebox.showerror("Error", "sudo or python3 not found.")
            self.btn_start.config(state="normal", bg=CLEAN_COL, fg="#0a0a0a")
            self._set_status("INACTIVE", TEXT_DIM)
            return
        try:
            if sudo_password is not None and self.monitor_proc.stdin:
                self.monitor_proc.stdin.write(sudo_password + "\n")
                self.monitor_proc.stdin.flush()
                self.monitor_proc.stdin.close()
        except Exception as exc:
            self._monitor_tail.append(f"Failed to send sudo password: {exc}")
        finally:
            sudo_password = None

        self.running = True
        self._start_time = time.time()
        self._set_status("ACTIVE", CLEAN_COL)
        self.btn_start.config(state="disabled", bg=BG3, fg=TEXT_DIM)
        self.btn_stop.config(state="normal", bg=THREAT_COL, fg="white",
                             activebackground="#b91c1c")
        self.session_lbl.config(text="running", fg=CLEAN_COL)
        self._set_statusbar("Monitor active — watching for threats system-wide.")
        self._alog(f"  [{self._ts()}] Monitor started.\n", "info")

        threading.Thread(target=self._read_monitor_output, daemon=True).start()
        self._start_log_tail()

    def _stop_monitor(self):
        if not self.running:
            return
        self.running = False
        self.log_stop.set()

        if self.monitor_proc:
            try:
                # Kill entire process group (kills sudo + python3 child)
                os.killpg(os.getpgid(self.monitor_proc.pid), signal.SIGTERM)
                self.monitor_proc.wait(timeout=3)
            except Exception:
                try:
                    self.monitor_proc.kill()
                except Exception:
                    pass
            self.monitor_proc = None

        self._set_status("INACTIVE", TEXT_DIM)
        self.btn_start.config(state="normal", bg=CLEAN_COL, fg="#0a0a0a")
        self.btn_stop.config(state="disabled", bg=BG3, fg=TEXT_DIM)
        self.session_lbl.config(text="stopped", fg=TEXT_DIM)
        self._start_time = None
        self._set_statusbar("Monitor stopped.")
        self._alog(f"  [{self._ts()}] Monitor stopped.\n\n", "dim")

    def _read_monitor_output(self):
        """Read stdout line by line — runs in daemon thread."""
        try:
            for line in self.monitor_proc.stdout:
                line = line.rstrip()
                self._monitor_tail.append(line)
                if len(self._monitor_tail) > 30:
                    self._monitor_tail.pop(0)
                self.event_queue.put(("line", line))
        except Exception:
            pass
        rc = self.monitor_proc.poll() if self.monitor_proc else None
        self.event_queue.put(("monitor_died", rc))

    def _check_monitor_alive(self):
        """Periodically check if monitor subprocess is still running."""
        if self.running and self.monitor_proc:
            if self.monitor_proc.poll() is not None:
                # Process died unexpectedly
                self.event_queue.put(("monitor_died", self.monitor_proc.returncode))
        self.root.after(2000, self._check_monitor_alive)

    # ── Log tail ───────────────────────────────────────────────────────────────

    def _start_log_tail(self):
        self.log_stop.clear()
        threading.Thread(target=self._tail_log, daemon=True).start()

    def _tail_log(self):
        """Find newest log file and tail it — runs in daemon thread."""
        log_file = None
        for _ in range(60):
            if self.log_stop.is_set():
                return
            files = sorted(LOGS_DIR.glob("*.jsonl")) if LOGS_DIR.exists() else []
            if files:
                log_file = files[-1]
                break
            time.sleep(0.1)

        if not log_file:
            return

        self.event_queue.put(("info", f"Logging to: {log_file.name}"))

        with open(log_file, "r") as f:
            f.seek(0, 2)
            while not self.log_stop.is_set():
                line = f.readline()
                if line:
                    try:
                        self.event_queue.put(("json", json.loads(line)))
                    except json.JSONDecodeError:
                        pass
                    # Check if a newer log file appeared
                    newer = sorted(LOGS_DIR.glob("*.jsonl"))
                    if newer and newer[-1] != log_file:
                        log_file = newer[-1]
                        f.close()
                        f = open(log_file, "r")
                        f.seek(0, 2)
                else:
                    time.sleep(0.05)

    # ── Simulation ─────────────────────────────────────────────────────────────

    def _run_simulation(self):
        if self.sim_proc and self.sim_proc.poll() is None:
            messagebox.showinfo("Simulator", "Simulation is already running.")
            return

        if not self.running:
            if not messagebox.askyesno("Simulator",
                    "Monitor is not running.\nDetection won't work.\nRun simulation anyway?"):
                return

        cmd = ["python3", str(SIM_PY),
               "--files", str(self.sim_files.get())]
        if self.fast_var.get():
            cmd.append("--fast")

        try:
            self.sim_proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1)
        except FileNotFoundError:
            messagebox.showerror("Error", "python3 or simulator.py not found.")
            return

        self.sim_status.config(text="⚡ Running...", fg=ACCENT2)
        self.btn_sim.config(state="disabled", text="Running...", bg=BG4)
        n = self.sim_files.get()
        self._alog(f"\n  [{self._ts()}] Simulation started ({n} files)...\n", "info")
        self.notebook.select(0)  # switch to alerts tab

        threading.Thread(target=self._stream_simulation, daemon=True).start()

    def _stream_simulation(self):
        """Stream simulator output line by line — daemon thread."""
        try:
            for line in self.sim_proc.stdout:
                self.event_queue.put(("simline", line.rstrip()))
        except Exception:
            pass
        self.event_queue.put(("simdone", None))

    # ── Queue polling (main thread) ────────────────────────────────────────────

    def _start_queue_poll(self):
        self.root.after(80, self._poll_queue)

    def _poll_queue(self):
        try:
            for _ in range(40):   # process up to 40 messages per tick
                t, d = self.event_queue.get_nowait()
                self._handle_msg(t, d)
        except queue.Empty:
            pass
        self.root.after(80, self._poll_queue)

    def _handle_msg(self, t, d):
        if t == "line":
            self._process_line(d)
        elif t == "json":
            self._process_json(d)
        elif t == "info":
            self._alog(f"  {d}\n", "dim")
        elif t == "simline":
            if d.strip():
                self._alog(f"  {d}\n", "dim")
        elif t == "simdone":
            self.sim_status.config(text="✓ Complete", fg=CLEAN_COL)
            self.btn_sim.config(state="normal", text="⚡  RUN SIMULATION",
                                bg=ACCENT2, fg="white")
            self._alog(f"  [{self._ts()}] Simulation complete.\n\n", "clean")
        elif t == "monitor_died":
            if self.running:
                self._set_status("CRASHED", THREAT_COL)
                self.running = False
                self.log_stop.set()
                self.btn_start.config(state="normal", bg=CLEAN_COL, fg="#0a0a0a")
                self.btn_stop.config(state="disabled", bg=BG3, fg=TEXT_DIM)
                self.session_lbl.config(text="crashed", fg=THREAT_COL)
                rc = "unknown" if d is None else d
                self._alog(f"\n  [{self._ts()}] Monitor process ended unexpectedly (exit={rc}).\n", "threat")
                if self._monitor_tail:
                    self._alog("  Last monitor output:\n", "dim")
                    for line in self._monitor_tail[-12:]:
                        if line.strip():
                            self._alog(f"    {line}\n", "reason")
                tail_text = "\n".join(self._monitor_tail).lower()
                if "password is required" in tail_text or "sorry, try again" in tail_text:
                    self._set_statusbar("sudo did not accept the password.")
                    messagebox.showerror(
                        "sudo Authentication Failed",
                        "sudo did not accept the password. Close and reopen the GUI, then try again.",
                    )
                else:
                    self._set_statusbar("Monitor stopped unexpectedly. See Live Alerts for the exact error.")
                self.monitor_proc = None

    def _process_line(self, line):
        """Parse stdout line from ransom_shield.py."""
        if not line.strip():
            return

        # Only use stdout for info/status lines — alerts come from JSON log
        if "THREAT" in line or "WARNING" in line:
            # Don't double-count — JSON records are the authoritative source
            # Just display the raw line without incrementing counters
            tag = "threat" if "THREAT" in line else "warn"
            self._alog(f"{line}\n", tag)
            # Highlight the reasons
        elif line.strip().startswith("→") or line.strip().startswith("->"):
            self._alog(f"{line}\n", "reason")
        elif "[INFO]" in line:
            self._alog(f"{line}\n", "dim")
        else:
            self._alog(f"{line}\n", "dim")

    def _process_json(self, rec):
        """Process a structured JSON log record — authoritative source for counters."""
        level   = rec.get("level", "")
        pid     = rec.get("pid", "?")
        comm    = rec.get("comm", "?")
        conf    = rec.get("confidence", 0.0)
        reasons = rec.get("reasons", [])
        ts      = rec.get("ts", self._ts())[:19]

        # Dedup: skip if same pid+level seen within 0.5s
        key = f"{pid}:{level}"
        now = time.time()
        last = self._last_alert.get(key, 0)
        if now - last < 0.5:
            return
        self._last_alert[key] = now

        if level == "THREAT":
            self._alog(f"\n", "")
            self._alog(f"  🚨 THREAT  ", "threat")
            self._alog(f"PID={pid} [{comm}]  conf={conf:.0%}  {ts}\n", "threat")
            for r in reasons:
                self._alog(f"     {r}\n", "reason")
            self.threat_count.set(self.threat_count.get() + 1)
            self._seen_pids.add(str(pid))
            self.pid_count.set(len(self._seen_pids))
            self._set_statusbar(f"🚨 THREAT: [{comm}] PID={pid}  conf={conf:.0%}")
            self.notebook.select(0)

        elif level == "WARNING":
            self._alog(f"  ⚠  WARNING  ", "warn")
            self._alog(f"PID={pid} [{comm}]  conf={conf:.0%}  {ts}\n", "warn")
            self.warn_count.set(self.warn_count.get() + 1)
            self._seen_pids.add(str(pid))
            self.pid_count.set(len(self._seen_pids))

        # Update log viewer
        self._append_log_viewer(json.dumps(rec, indent=None) + "\n")

    # ── Log viewer ─────────────────────────────────────────────────────────────

    def _refresh_log_viewer(self):
        if not LOGS_DIR.exists():
            return
        files = sorted(LOGS_DIR.glob("*.jsonl"))
        if not files:
            return
        latest = files[-1]
        self.log_viewer.config(state="normal")
        self.log_viewer.delete("1.0", "end")
        try:
            content = latest.read_text()
            # Pretty-format each line
            for line in content.splitlines():
                try:
                    rec = json.loads(line)
                    self.log_viewer.insert("end", json.dumps(rec) + "\n")
                except Exception:
                    self.log_viewer.insert("end", line + "\n")
        except Exception:
            pass
        self.log_viewer.see("end")
        self.log_viewer.config(state="disabled")

    def _append_log_viewer(self, text):
        self.log_viewer.config(state="normal")
        self.log_viewer.insert("end", text)
        self.log_viewer.config(state="disabled")

    # ── Uptime timer ───────────────────────────────────────────────────────────

    def _start_uptime_timer(self):
        self.root.after(1000, self._update_uptime)

    def _update_uptime(self):
        if self.running and self._start_time:
            elapsed = int(time.time() - self._start_time)
            h, r = divmod(elapsed, 3600)
            m, s = divmod(r, 60)
            self.uptime_str.set(f"{h:02d}:{m:02d}:{s:02d}")
        else:
            self.uptime_str.set("--:--:--")
        self.root.after(1000, self._update_uptime)

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _alog(self, text, tag=""):
        """Append to the alert feed."""
        self.alert_log.config(state="normal")
        if tag:
            self.alert_log.insert("end", text, tag)
        else:
            self.alert_log.insert("end", text)
        self.alert_log.see("end")
        self.alert_log.config(state="disabled")

    def _set_status(self, text, color):
        self.status_lbl.config(text=f" {text}", fg=color)
        self.status_dot.config(fg=color)

    def _set_statusbar(self, text):
        self.statusbar.config(text=f"  {text}")

    def _clear_alerts(self):
        self.alert_log.config(state="normal")
        self.alert_log.delete("1.0", "end")
        self.alert_log.config(state="disabled")
        self._alog("  Alert feed cleared.\n\n", "dim")

    def _reset_stats(self):
        self.threat_count.set(0)
        self.warn_count.set(0)
        self.pid_count.set(0)
        self._seen_pids.clear()
        self._last_alert.clear()

    def _ts(self):
        return datetime.now().strftime("%H:%M:%S")

    def on_close(self):
        if self.running:
            if messagebox.askyesno("Quit", "Monitor is running.\nStop it and quit?"):
                self._stop_monitor()
                self.root.destroy()
        else:
            self.root.destroy()


# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", 1.2)
    except Exception:
        pass

    app = RansomShieldGUI(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)

    root.update_idletasks()
    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()
    w  = root.winfo_width()
    h  = root.winfo_height()
    root.geometry(f"+{(sw-w)//2}+{(sh-h)//2}")

    root.mainloop()


if __name__ == "__main__":
    main()
