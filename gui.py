#!/usr/bin/env python3
"""
gui.py — Ransom Shield Desktop GUI v3
--------------------------------------
Project: Ransom Shield - Intelligent Ransomware Detection
College: LBS College of Engineering | BTech IT

Usage:
    python3 gui.py          (prompts for sudo password)
    sudo python3 gui.py     (no password prompt needed)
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

# ── Paths ───────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).resolve().parent
MONITOR_PY = BASE_DIR / "ransom_shield.py"
SIM_PY     = BASE_DIR / "sandbox" / "simulator.py"
LOGS_DIR   = BASE_DIR / "logs"

# ── Palette ─────────────────────────────────────────────────────────────────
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
CARD_BG    = "#1a2030"
HIGHLIGHT  = "#2d333b"

# ── Fonts (defined once after Tk() is created) ───────────────────────────────
F_TITLE   = ("Courier", 17, "bold")
F_HEAD    = ("Courier", 10, "bold")
F_BODY    = ("Courier", 10)
F_SMALL   = ("Courier", 9)
F_TINY    = ("Courier", 8)
F_COUNTER = ("Courier", 26, "bold")
F_BTN     = ("Courier", 10, "bold")
F_MONO    = ("Courier", 9)


def _btn(parent, text, cmd, bg=BG3, fg=TEXT, width=None, pady=8, state="normal"):
    kw = dict(text=text, command=cmd, font=F_BTN, bg=bg, fg=fg,
              relief="flat", cursor="hand2", activebackground=bg,
              activeforeground=fg, pady=pady, state=state, bd=0)
    if width:
        kw["width"] = width
    b = tk.Button(parent, **kw)
    b.pack(fill="x", pady=(0, 4))
    return b


def _card(parent, title="", bg=BG2, pady=6):
    outer = tk.Frame(parent, bg=BORDER)
    outer.pack(fill="x", pady=(0, pady))
    inner = tk.Frame(outer, bg=bg)
    inner.pack(fill="x", padx=1, pady=1)
    if title:
        hdr = tk.Frame(inner, bg=bg)
        hdr.pack(fill="x", padx=10, pady=(7, 0))
        tk.Label(hdr, text=title.upper(), font=F_TINY, bg=bg, fg=TEXT_DIM).pack(side="left")
        tk.Frame(inner, bg=BORDER, height=1).pack(fill="x", padx=10, pady=(4, 0))
    body = tk.Frame(inner, bg=bg)
    body.pack(fill="x", padx=10, pady=8)
    return body


def _sep(parent, bg=BG2):
    tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", pady=4)


def _label(parent, text, font=F_SMALL, fg=TEXT_DIM, bg=BG2, anchor="w", pady=0):
    tk.Label(parent, text=text, font=font, fg=fg, bg=bg, anchor=anchor).pack(
        anchor=anchor, pady=pady)


def _chk(parent, text, var, fg=TEXT_DIM, bg=BG2):
    tk.Checkbutton(parent, text=text, variable=var, font=F_SMALL,
                   bg=bg, fg=fg, selectcolor=BG3,
                   activebackground=bg, activeforeground=fg).pack(anchor="w")


# ── Threat banner flash ──────────────────────────────────────────────────────
class ThreatBanner(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=THREAT_COL, height=0)
        self.pack(fill="x")
        self._lbl = tk.Label(self, text="", font=F_HEAD,
                             bg=THREAT_COL, fg="white")
        self._lbl.pack(pady=4)
        self._active = False

    def flash(self, text):
        self._lbl.config(text=f"  🚨  {text}  🚨  ")
        self.config(height=30)
        self._active = True
        self.after(4000, self._hide)

    def _hide(self):
        self._active = False
        self.config(height=0)
        self._lbl.config(text="")


# ── Main Application ─────────────────────────────────────────────────────────
class RansomShieldGUI:

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Ransom Shield  —  Intelligent Ransomware Detection")
        self.root.geometry("1300x820")
        self.root.minsize(1050, 680)
        self.root.configure(bg=BG)

        # State
        self.monitor_proc  = None
        self.sim_proc      = None
        self.running       = False
        self.event_queue   = queue.Queue()
        self.log_stop      = threading.Event()
        self._seen_pids    = {}        # pid → {comm, level, ts, conf}
        self._monitor_tail = []
        self._last_alert   = {}        # pid:level → float(time)
        self._alert_records = []       # list of dicts for copy/export

        # Tkinter vars
        self.threat_count = tk.IntVar(value=0)
        self.warn_count   = tk.IntVar(value=0)
        self.pid_count    = tk.IntVar(value=0)
        self.uptime_str   = tk.StringVar(value="--:--:--")
        self._start_time  = None
        self.verbose_var  = tk.BooleanVar(value=False)
        self.kill_var     = tk.BooleanVar(value=False)
        self.sim_files    = tk.IntVar(value=60)
        self.fast_var     = tk.BooleanVar(value=False)
        self.sim_ext_var  = tk.StringVar(value=".locked")

        self._build_ui()
        self._start_queue_poll()
        self._start_uptime_timer()
        self._check_monitor_alive()

    # ── Top-level layout ──────────────────────────────────────────────────────

    def _build_ui(self):
        self._banner = ThreatBanner(self.root)
        self._build_topbar()

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=10, pady=(6, 2))

        sidebar = tk.Frame(body, bg=BG, width=272)
        sidebar.pack(side="left", fill="y", padx=(0, 8))
        sidebar.pack_propagate(False)

        right = tk.Frame(body, bg=BG)
        right.pack(side="left", fill="both", expand=True)

        self._build_sidebar(sidebar)
        self._build_tabs(right)
        self._build_statusbar()

    # ── Top bar ───────────────────────────────────────────────────────────────

    def _build_topbar(self):
        bar = tk.Frame(self.root, bg=BG2, height=58)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        tk.Label(bar, text="⚔  RANSOM SHIELD", font=F_TITLE,
                 bg=BG2, fg=ACCENT).pack(side="left", padx=18, pady=8)
        tk.Label(bar,
                 text="Intelligent Ransomware Detection  ·  eBPF + Behavioral + XGBoost ML  ·  LBS College of Engineering",
                 font=F_TINY, bg=BG2, fg=TEXT_DIM).pack(side="left")

        # uptime
        tk.Label(bar, textvariable=self.uptime_str, font=F_SMALL,
                 bg=BG2, fg=ACCENT).pack(side="right", padx=(0, 16))
        tk.Label(bar, text="Uptime:", font=F_TINY, bg=BG2,
                 fg=TEXT_DIM).pack(side="right")

        # status pill
        pill = tk.Frame(bar, bg=BG3, padx=12, pady=4)
        pill.pack(side="right", padx=14, pady=12)
        self.status_dot = tk.Label(pill, text="●", font=F_SMALL, bg=BG3, fg=TEXT_DIM)
        self.status_dot.pack(side="left")
        self.status_lbl = tk.Label(pill, text=" INACTIVE",
                                   font=("Courier", 9, "bold"), bg=BG3, fg=TEXT_DIM)
        self.status_lbl.pack(side="left")

    # ── Sidebar ───────────────────────────────────────────────────────────────

    def _build_sidebar(self, p):
        # Scrollable sidebar
        canvas = tk.Canvas(p, bg=BG, bd=0, highlightthickness=0)
        sb = ttk.Scrollbar(p, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        frame = tk.Frame(canvas, bg=BG)
        cwin = canvas.create_window((0, 0), window=frame, anchor="nw")

        def _on_resize(e):
            canvas.itemconfig(cwin, width=e.width)
        canvas.bind("<Configure>", _on_resize)
        frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(-1*(e.delta//120), "units"))
        canvas.bind_all("<Button-4>",   lambda e: canvas.yview_scroll(-1, "units"))
        canvas.bind_all("<Button-5>",   lambda e: canvas.yview_scroll(1, "units"))

        self._build_controls(frame)
        self._build_stats(frame)
        self._build_sim_panel(frame)
        self._build_coverage_panel(frame)

    def _build_controls(self, p):
        card = _card(p, "Monitor Control")

        self.btn_start = tk.Button(card, text="▶  START MONITOR",
            font=F_BTN, bg=CLEAN_COL, fg="#0a0a0a", relief="flat",
            cursor="hand2", activebackground="#16a34a", activeforeground="#0a0a0a",
            command=self._start_monitor, pady=9)
        self.btn_start.pack(fill="x", pady=(0, 4))

        self.btn_stop = tk.Button(card, text="■  STOP MONITOR",
            font=F_BTN, bg=BG3, fg=TEXT_DIM, relief="flat",
            cursor="hand2", state="disabled",
            command=self._stop_monitor, pady=9)
        self.btn_stop.pack(fill="x", pady=(0, 6))

        _sep(card)
        _chk(card, " Verbose output", self.verbose_var)
        _chk(card, " Kill mode (terminate threats)", self.kill_var, THREAT_COL)

    def _build_stats(self, p):
        card = _card(p, "Detection Stats")

        g = tk.Frame(card, bg=BG2)
        g.pack(fill="x")
        g.columnconfigure((0, 1), weight=1)

        def _cell(row, col, label, var, color):
            c = tk.Frame(g, bg=BG3, padx=6, pady=8)
            c.grid(row=row, column=col, padx=2, pady=2, sticky="ew")
            tk.Label(c, textvariable=var, font=F_COUNTER, bg=BG3, fg=color).pack()
            tk.Label(c, text=label, font=F_TINY, bg=BG3, fg=TEXT_DIM).pack()

        _cell(0, 0, "THREATS",  self.threat_count, THREAT_COL)
        _cell(0, 1, "WARNINGS", self.warn_count,   WARN_COL)
        _cell(1, 0, "PIDS",     self.pid_count,    ACCENT)

        sess = tk.Frame(g, bg=BG3, padx=6, pady=8)
        sess.grid(row=1, column=1, padx=2, pady=2, sticky="ew")
        tk.Label(sess, text="SESSION", font=F_TINY, bg=BG3, fg=TEXT_DIM).pack()
        self.session_lbl = tk.Label(sess, text="inactive", font=F_TINY, bg=BG3, fg=TEXT_DIM)
        self.session_lbl.pack()

        row_btns = tk.Frame(card, bg=BG2)
        row_btns.pack(fill="x", pady=(6, 0))
        tk.Button(row_btns, text="Reset Stats", font=F_TINY, bg=BG3, fg=TEXT_DIM,
                  relief="flat", cursor="hand2", command=self._reset_stats
                  ).pack(side="left", fill="x", expand=True, padx=(0, 2))
        tk.Button(row_btns, text="Export Log", font=F_TINY, bg=BG3, fg=TEXT_DIM,
                  relief="flat", cursor="hand2", command=self._export_log
                  ).pack(side="left", fill="x", expand=True)

    def _build_sim_panel(self, p):
        card = _card(p, "Sandbox Simulator")

        _label(card, "Safe in-memory simulation — no real files touched.", fg=TEXT_DIM)
        _sep(card)

        row = tk.Frame(card, bg=BG2)
        row.pack(fill="x")
        _label(row, "Victim files:", bg=BG2)
        self._sim_count_lbl = tk.Label(row, text="60", font=F_SMALL, bg=BG2, fg=ACCENT)
        self._sim_count_lbl.pack(side="right")

        tk.Scale(card, from_=10, to=150, orient="horizontal",
                 variable=self.sim_files,
                 command=lambda v: self._sim_count_lbl.config(text=str(int(float(v)))),
                 bg=BG2, fg=TEXT, troughcolor=BG3,
                 highlightbackground=BG2, showvalue=False, font=F_SMALL
                 ).pack(fill="x")

        # Extension chooser
        row2 = tk.Frame(card, bg=BG2)
        row2.pack(fill="x", pady=(4, 0))
        _label(row2, "Extension:", bg=BG2)
        ext_menu = ttk.Combobox(row2, textvariable=self.sim_ext_var, width=14,
                                values=[".locked", ".gnncry", ".blackcat",
                                        ".lockbit", ".akira", ".crypt", ".enc"],
                                state="readonly", font=F_SMALL)
        ext_menu.pack(side="right")

        _chk(card, " Fast mode (no delays)", self.fast_var)

        self.btn_sim = tk.Button(card, text="⚡  RUN SIMULATION",
            font=F_BTN, bg=ACCENT2, fg="white", relief="flat",
            cursor="hand2", activebackground="#5b21b6", activeforeground="white",
            command=self._run_simulation, pady=7)
        self.btn_sim.pack(fill="x", pady=(8, 4))

        # GonnaCry quick button
        self.btn_gonna = tk.Button(card, text="☣  GONNACRY DEMO",
            font=F_BTN, bg="#7f1d1d", fg="#fca5a5", relief="flat",
            cursor="hand2", activebackground="#991b1b", activeforeground="white",
            command=self._run_gonnacry_demo, pady=7)
        self.btn_gonna.pack(fill="x", pady=(0, 4))

        self.sim_status = tk.Label(card, text="", font=F_SMALL, bg=BG2, fg=TEXT_DIM)
        self.sim_status.pack(anchor="w")

    def _build_coverage_panel(self, p):
        card = _card(p, "Signature Coverage")
        families = [
            ("WannaCry",      THREAT_COL), ("LockBit 2/3",   THREAT_COL),
            ("BlackCat/ALPHV",THREAT_COL), ("Conti",          THREAT_COL),
            ("Akira",         THREAT_COL), ("Hive",           THREAT_COL),
            ("Royal",         THREAT_COL), ("Medusa",         THREAT_COL),
            ("Cl0p",          THREAT_COL), ("REvil",          THREAT_COL),
            ("DarkSide",      THREAT_COL), ("Ryuk",           THREAT_COL),
            ("Babuk",         THREAT_COL), ("Play",           THREAT_COL),
            ("Maze",          THREAT_COL), ("Dharma",         THREAT_COL),
            ("GonnaCry",      WARN_COL),   ("Locky",          WARN_COL),
            ("TeslaCrypt",    WARN_COL),   ("Cerber",         WARN_COL),
            ("Cuba",          WARN_COL),   ("Lorenz",         WARN_COL),
            ("NotPetya",      WARN_COL),   ("CryptoLocker",   WARN_COL),
            ("Snatch",        WARN_COL),   ("Diavol",         WARN_COL),
        ]
        wrap = tk.Frame(card, bg=BG2)
        wrap.pack(fill="x")
        for i, (name, col) in enumerate(families):
            pill = tk.Frame(wrap, bg=BG3, padx=4, pady=2)
            pill.grid(row=i // 2, column=i % 2, padx=2, pady=2, sticky="ew")
            wrap.columnconfigure(i % 2, weight=1)
            tk.Label(pill, text=f"✓ {name}", font=F_TINY, bg=BG3, fg=col).pack(anchor="w")

        tk.Label(card, text=f"+ entropy detection  ·  {1009} SHA-256 hashes",
                 font=F_TINY, bg=BG2, fg=TEXT_DIM).pack(anchor="w", pady=(6, 0))

    # ── Tabs ──────────────────────────────────────────────────────────────────

    def _build_tabs(self, p):
        style = ttk.Style()
        style.theme_use("default")
        style.configure("RS.TNotebook", background=BG, borderwidth=0, tabmargins=0)
        style.configure("RS.TNotebook.Tab", background=BG3, foreground=TEXT_DIM,
                        font=("Courier", 9, "bold"), padding=[16, 6])
        style.map("RS.TNotebook.Tab",
                  background=[("selected", BG2)],
                  foreground=[("selected", ACCENT)])

        self.notebook = ttk.Notebook(p, style="RS.TNotebook")
        self.notebook.pack(fill="both", expand=True)

        tabs = [
            (" 🚨 LIVE ALERTS ",  self._build_tab_alerts),
            (" 📋 PROCESSES ",    self._build_tab_processes),
            (" ⚡ SIMULATION ",   self._build_tab_simulation),
            (" 📄 LOG VIEWER ",   self._build_tab_logs),
            (" ℹ  HELP & RUN ",   self._build_tab_help),
            (" 👥 ABOUT ",        self._build_tab_about),
        ]
        for title, builder in tabs:
            frame = tk.Frame(self.notebook, bg=BG2)
            self.notebook.add(frame, text=title)
            builder(frame)

    # ── Tab: Live Alerts ──────────────────────────────────────────────────────

    def _build_tab_alerts(self, p):
        bar = tk.Frame(p, bg=BG2)
        bar.pack(fill="x", padx=8, pady=(6, 4))
        tk.Label(bar, text="Real-time detection feed — all 3 layers (Signature · Behavioral · ML)",
                 font=F_SMALL, bg=BG2, fg=TEXT_DIM).pack(side="left")

        for txt, cmd in [("Copy All", self._copy_alerts),
                         ("Clear",    self._clear_alerts)]:
            tk.Button(bar, text=txt, font=F_TINY, bg=BG3, fg=TEXT_DIM,
                      relief="flat", cursor="hand2", command=cmd
                      ).pack(side="right", padx=2)

        self.alert_log = scrolledtext.ScrolledText(
            p, font=F_BODY, bg=BG, fg=TEXT,
            insertbackground=ACCENT, selectbackground=ACCENT2,
            relief="flat", bd=0, wrap="word", state="disabled")
        self.alert_log.pack(fill="both", expand=True, padx=4, pady=(0, 4))

        tags = [
            ("threat",  THREAT_COL, True,  12),
            ("warn",    WARN_COL,   True,  10),
            ("clean",   CLEAN_COL,  False, 10),
            ("info",    ACCENT,     False, 10),
            ("dim",     TEXT_DIM,   False, 9),
            ("reason",  "#8b9ab5",  False, 9),
            ("ts",      "#4a5568",  False, 9),
            ("header",  ACCENT,     True,  11),
            ("banner",  THREAT_COL, True,  13),
        ]
        for name, fg, bold, size in tags:
            self.alert_log.tag_config(
                name, foreground=fg,
                font=tkfont.Font(family="Courier", size=size,
                                 weight="bold" if bold else "normal"))

        self._alog("  ⚔  RANSOM SHIELD  —  Live Alert Feed\n", "header")
        self._alog("  Click ▶ START MONITOR in the sidebar, then run a simulation.\n\n", "dim")

    # ── Tab: Processes ────────────────────────────────────────────────────────

    def _build_tab_processes(self, p):
        bar = tk.Frame(p, bg=BG2)
        bar.pack(fill="x", padx=8, pady=(6, 4))
        tk.Label(bar, text="Flagged processes this session",
                 font=F_SMALL, bg=BG2, fg=TEXT_DIM).pack(side="left")
        tk.Button(bar, text="Clear Table", font=F_TINY, bg=BG3, fg=TEXT_DIM,
                  relief="flat", cursor="hand2",
                  command=self._clear_process_table).pack(side="right")

        cols = ("pid", "comm", "level", "conf", "time", "layers")
        style = ttk.Style()
        style.configure("RS.Treeview", background=BG, fieldbackground=BG,
                        foreground=TEXT, rowheight=26,
                        font=("Courier", 9), borderwidth=0)
        style.configure("RS.Treeview.Heading", background=BG3,
                        foreground=ACCENT, font=("Courier", 9, "bold"), relief="flat")
        style.map("RS.Treeview", background=[("selected", HIGHLIGHT)],
                  foreground=[("selected", TEXT)])

        self.proc_tree = ttk.Treeview(p, columns=cols, show="headings",
                                      style="RS.Treeview", selectmode="browse")
        widths = {"pid": 70, "comm": 160, "level": 90, "conf": 70,
                  "time": 90, "layers": 280}
        for c in cols:
            self.proc_tree.heading(c, text=c.upper())
            self.proc_tree.column(c, width=widths.get(c, 100), anchor="w")

        vsb = ttk.Scrollbar(p, orient="vertical", command=self.proc_tree.yview)
        self.proc_tree.configure(yscrollcommand=vsb.set)
        self.proc_tree.pack(fill="both", expand=True, padx=4, side="left")
        vsb.pack(side="right", fill="y", pady=(0, 4))

        self.proc_tree.tag_configure("threat", foreground=THREAT_COL)
        self.proc_tree.tag_configure("warn",   foreground=WARN_COL)

    # ── Tab: Simulation ───────────────────────────────────────────────────────

    def _build_tab_simulation(self, p):
        left = tk.Frame(p, bg=BG2, width=360)
        left.pack(side="left", fill="y", padx=(8, 4), pady=8)
        left.pack_propagate(False)

        right = tk.Frame(p, bg=BG2)
        right.pack(side="left", fill="both", expand=True, padx=(0, 8), pady=8)

        # Left: controls
        tk.Label(left, text="SIMULATION CONTROLS", font=F_HEAD,
                 bg=BG2, fg=ACCENT).pack(anchor="w", pady=(4, 8))

        _label(left, "The built-in simulator mimics ransomware behaviour\nin a safe temp directory. No real files are touched.",
               fg=TEXT_DIM, bg=BG2)
        _sep(left, BG2)

        row = tk.Frame(left, bg=BG2)
        row.pack(fill="x")
        _label(row, "Victim files:", bg=BG2)
        lbl = tk.Label(row, textvariable=self.sim_files, font=F_SMALL, bg=BG2, fg=ACCENT)
        lbl.pack(side="right")
        tk.Scale(left, from_=10, to=150, orient="horizontal",
                 variable=self.sim_files, bg=BG2, fg=TEXT, troughcolor=BG3,
                 highlightbackground=BG2, showvalue=False, font=F_SMALL).pack(fill="x")

        row2 = tk.Frame(left, bg=BG2)
        row2.pack(fill="x", pady=(6, 0))
        _label(row2, "Extension:", bg=BG2)
        ttk.Combobox(row2, textvariable=self.sim_ext_var, width=14,
                     values=[".locked", ".gnncry", ".blackcat", ".lockbit",
                              ".akira", ".medusa", ".crypt", ".enc"],
                     state="readonly", font=F_SMALL).pack(side="right")

        _chk(left, " Fast mode (no delays between operations)", self.fast_var, bg=BG2)
        _sep(left, BG2)

        tk.Button(left, text="⚡  RUN SIMULATION",
                  font=F_BTN, bg=ACCENT2, fg="white", relief="flat",
                  cursor="hand2", activebackground="#5b21b6", activeforeground="white",
                  command=self._run_simulation, pady=9
                  ).pack(fill="x", pady=(0, 4))

        tk.Button(left, text="☣  GONNACRY DEMO  (uses .gnncry)",
                  font=F_BTN, bg="#7f1d1d", fg="#fca5a5", relief="flat",
                  cursor="hand2", activebackground="#991b1b", activeforeground="white",
                  command=self._run_gonnacry_demo, pady=9
                  ).pack(fill="x", pady=(0, 4))

        tk.Button(left, text="▶  BENIGN CONTROL RUN  (no extension rename)",
                  font=F_BTN, bg=BG3, fg=TEXT_DIM, relief="flat",
                  cursor="hand2", command=self._run_benign_demo, pady=9
                  ).pack(fill="x")

        self.sim_status_tab = tk.Label(left, text="", font=F_SMALL, bg=BG2, fg=TEXT_DIM)
        self.sim_status_tab.pack(anchor="w", pady=(6, 0))

        # Right: live sim output
        tk.Label(right, text="SIMULATION OUTPUT", font=F_HEAD,
                 bg=BG2, fg=ACCENT).pack(anchor="w", pady=(4, 8))
        self.sim_output = scrolledtext.ScrolledText(
            right, font=F_MONO, bg=BG, fg=TEXT_DIM,
            relief="flat", bd=0, wrap="word", state="disabled")
        self.sim_output.pack(fill="both", expand=True)
        self.sim_output.tag_config("stage", foreground=ACCENT, font=("Courier", 9, "bold"))
        self.sim_output.tag_config("ok",    foreground=CLEAN_COL)
        self.sim_output.tag_config("done",  foreground=WARN_COL, font=("Courier", 9, "bold"))

    # ── Tab: Log Viewer ───────────────────────────────────────────────────────

    def _build_tab_logs(self, p):
        bar = tk.Frame(p, bg=BG2)
        bar.pack(fill="x", padx=8, pady=(6, 4))
        tk.Label(bar, text="JSONL structured log records", font=F_SMALL,
                 bg=BG2, fg=TEXT_DIM).pack(side="left")
        for txt, cmd in [("Refresh",     self._refresh_log_viewer),
                         ("Export JSON", self._export_log)]:
            tk.Button(bar, text=txt, font=F_TINY, bg=BG3, fg=TEXT_DIM,
                      relief="flat", cursor="hand2", command=cmd
                      ).pack(side="right", padx=2)

        self.log_viewer = scrolledtext.ScrolledText(
            p, font=F_MONO, bg=BG, fg=TEXT_DIM,
            relief="flat", bd=0, wrap="none", state="disabled")
        self.log_viewer.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        self.log_viewer.tag_config("threat", foreground=THREAT_COL)
        self.log_viewer.tag_config("warn",   foreground=WARN_COL)

    # ── Tab: Help & How to Run ────────────────────────────────────────────────

    def _build_tab_help(self, p):
        canvas = tk.Canvas(p, bg=BG2, bd=0, highlightthickness=0)
        sb = ttk.Scrollbar(p, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        canvas.pack(fill="both", expand=True)
        f = tk.Frame(canvas, bg=BG2, padx=24, pady=14)
        cw = canvas.create_window((0, 0), window=f, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(cw, width=e.width))
        f.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        def section(title):
            tk.Label(f, text=title, font=F_HEAD, bg=BG2, fg=ACCENT
                     ).pack(anchor="w", pady=(14, 2))
            tk.Frame(f, bg=BORDER, height=1).pack(fill="x", pady=(0, 6))

        def line(text, color=TEXT, font=F_SMALL, indent=0):
            tk.Label(f, text=("  " * indent) + text, font=font,
                     bg=BG2, fg=color, justify="left", anchor="w",
                     wraplength=800).pack(anchor="w", pady=1)

        def code(text):
            box = tk.Frame(f, bg=BG3, padx=10, pady=6)
            box.pack(fill="x", pady=3)
            tk.Label(box, text=text, font=F_MONO, bg=BG3, fg=CLEAN_COL,
                     justify="left", anchor="w").pack(anchor="w")

        section("REQUIREMENTS")
        line("• Root/sudo access (eBPF requires kernel privileges)")
        line("• Python 3.8+  with: pip install xgboost scikit-learn numpy pandas bcc")
        line("• BCC (eBPF): sudo apt install bpfcc-tools python3-bpfcc")
        line("• Tkinter:    sudo apt install python3-tk")

        section("STEP 1 — (Optional) Retrain the ML model")
        code("cd /home/abdul-khader-a/Ransom_shieldgrok/ransom_shield")
        code("python3 ransom_shield.py --train")
        line("Trains XGBoost on 13,000 real-world samples. Saves model to ml/.")

        section("STEP 2 — Start the detector (Terminal A)")
        code("sudo python3 ransom_shield.py")
        line("OR launch this GUI and click ▶ START MONITOR in the sidebar.")
        line("You will see: [RS] Ransom Shield running — monitoring all processes...", CLEAN_COL)

        section("STEP 3 — Run a safe simulation (Terminal B)")
        code("python3 sandbox/simulator.py --files 60 --ext .gnncry --debug")
        line("This mimics GonnaCry exactly:")
        line("Stage 1: Creates 60 victim files",        TEXT_DIM, indent=1)
        line("Stage 2: Truncates + rewrites each file (encryption pattern)", TEXT_DIM, indent=1)
        line("Stage 3: Renames every file to .gnncry",  TEXT_DIM, indent=1)
        line("Stage 4: chmod 000 on all files",         TEXT_DIM, indent=1)
        line("Stage 5: Deletes shadow/backup copies",   TEXT_DIM, indent=1)
        line("Stage 6: Drops README_FOR_DECRYPT.txt",   TEXT_DIM, indent=1)
        line("Stage 7: C2 beacon to ports 4444/1337/31337", TEXT_DIM, indent=1)

        section("STEP 4 — Watch alerts appear in Terminal A")
        line("Expected output within seconds:", CLEAN_COL)
        code("[THREAT] PID=XXXX comm=python3  conf=1.00\n"
             "  [SIG:EXTENSION] RANSOM_EXT_DEFINITE: .gnncry\n"
             "  [BEH] RANSOM_RENAME, MASS_TRUNCATE, WRITE_BURST...\n"
             "  [ML]  XGBoost P(ransom)=0.9982")

        section("OTHER USEFUL COMMANDS")
        code("python3 sandbox/simulator.py --no-rename --files 20  # benign baseline test")
        code("python3 analyze_logs.py                               # review past log files")
        code("python3 ransom_shield.py --verbose                    # see all syscall events")
        code("python3 ransom_shield.py --kill                       # auto-kill detected threats")

        section("DETECTION LAYERS")
        layers = [
            ("Signature",   "File extensions, ransom note names, process names, SHA-256 hash DB"),
            ("Behavioral",  "Proportional scoring: renames, truncations, deletes, write bursts, entropy"),
            ("ML (XGBoost)","Trained on 13,000 CSU real-world samples, threshold=0.969, precision=100%"),
            ("Entropy",     "Shannon entropy ≥ 7.85 on written data → AES/ChaCha ciphertext detected"),
            ("Decision",    "7-rule fusion engine with ML veto, cooldown, history escalation"),
        ]
        for name, desc in layers:
            row = tk.Frame(f, bg=BG3, padx=10, pady=6)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=f"{name:<14}", font=("Courier", 9, "bold"),
                     bg=BG3, fg=ACCENT).pack(side="left")
            tk.Label(row, text=desc, font=F_SMALL, bg=BG3, fg=TEXT,
                     justify="left", anchor="w").pack(side="left")

    # ── Tab: About ────────────────────────────────────────────────────────────

    def _build_tab_about(self, p):
        outer = tk.Frame(p, bg=BG2)
        outer.pack(fill="both", expand=True)
        f = tk.Frame(outer, bg=BG2)
        f.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(f, text="⚔  RANSOM SHIELD", font=("Courier", 22, "bold"),
                 bg=BG2, fg=ACCENT).pack(pady=(0, 4))
        tk.Label(f, text="Intelligent Ransomware Detection through Real-Time Behavioral Analysis",
                 font=F_SMALL, bg=BG2, fg=TEXT_DIM).pack()
        tk.Frame(f, bg=BORDER, height=1, width=500).pack(pady=14)

        info = [
            ("College",      "LBS College of Engineering"),
            ("Department",   "BTech Information Technology"),
            ("",             ""),
            ("Team",         "Abdul Khader A    — KSD22IT001"),
            ("",             "Devika H          — KSD22IT011"),
            ("",             "Hanna Fathima     — KSD22IT016"),
            ("",             "Khadeejath Jumana — KSD22IT021"),
            ("",             ""),
            ("Guide",        "Dr. Sulphikar A"),
            ("Coordinator",  "Dr. Anver S.R"),
            ("",             ""),
            ("Stack",        "eBPF · BCC · Python · XGBoost · Tkinter"),
            ("Detection",    "Signature + Behavioral + ML + Entropy"),
            ("Syscalls",     "openat  write  rename  unlink  connect"),
            ("",             "ftruncate  chmod  mmap  sendfile  clone  kill"),
            ("",             ""),
            ("Families",     "30 ransomware families covered (100%)"),
            ("ML Dataset",   "13,000 samples — CSU real-world ransomware data"),
            ("ML Accuracy",  "98% accuracy · 100% precision · threshold=0.969"),
        ]
        for label, value in info:
            row = tk.Frame(f, bg=BG2)
            row.pack(anchor="w", pady=1)
            if label:
                tk.Label(row, text=f"{label:<14}", font=F_SMALL,
                         bg=BG2, fg=TEXT_DIM).pack(side="left")
                tk.Label(row, text=value, font=F_SMALL,
                         bg=BG2, fg=TEXT).pack(side="left")
            else:
                tk.Label(row, text=value, font=F_SMALL,
                         bg=BG2, fg=TEXT_DIM).pack(side="left", padx=(115, 0))

        tk.Frame(f, bg=BORDER, height=1, width=500).pack(pady=14)
        tk.Label(f, text="Ransom Shield v3.0  ·  2024–2025", font=F_TINY,
                 bg=BG2, fg=TEXT_DIM).pack()

    # ── Status bar ────────────────────────────────────────────────────────────

    def _build_statusbar(self):
        bar = tk.Frame(self.root, bg=BG3, height=22)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        self.statusbar = tk.Label(bar, text="  Ready. Click ▶ START MONITOR to begin.",
                                  font=F_TINY, bg=BG3, fg=TEXT_DIM, anchor="w")
        self.statusbar.pack(side="left", fill="x", expand=True, padx=4)
        tk.Label(bar, text="Ransom Shield v3.0  ·  LBS College of Engineering",
                 font=F_TINY, bg=BG3, fg=TEXT_DIM).pack(side="right", padx=8)

    # ── Monitor control ───────────────────────────────────────────────────────

    def _start_monitor(self):
        if self.running:
            return
        args = ["python3", str(MONITOR_PY)]
        if self.verbose_var.get():
            args.append("--verbose")
        if self.kill_var.get():
            args.append("--kill")

        if os.geteuid() == 0:
            self._launch_monitor(args)
            return

        if not shutil.which("sudo"):
            messagebox.showerror("Error", "sudo not found.")
            return

        pw = simpledialog.askstring("Administrator Password",
                                    "Enter your sudo password to start Ransom Shield:",
                                    show="*", parent=self.root)
        if not pw:
            self._set_statusbar("Start cancelled.")
            return

        self._set_status("AUTH", WARN_COL)
        self._launch_monitor(["sudo", "-k", "-S", "-p", "", "--", *args],
                              sudo_password=pw)

    def _launch_monitor(self, cmd, sudo_password=None):
        if self.running:
            return
        self._monitor_tail.clear()
        try:
            self.monitor_proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if sudo_password else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True, bufsize=1,
                cwd=str(BASE_DIR),
                preexec_fn=os.setsid)
        except FileNotFoundError:
            messagebox.showerror("Error", "sudo or python3 not found.")
            self._set_status("INACTIVE", TEXT_DIM)
            return

        try:
            if sudo_password and self.monitor_proc.stdin:
                self.monitor_proc.stdin.write(sudo_password + "\n")
                self.monitor_proc.stdin.flush()
                self.monitor_proc.stdin.close()
        except Exception as e:
            self._monitor_tail.append(str(e))
        finally:
            sudo_password = None

        self.running = True
        self._start_time = time.time()
        self._set_status("ACTIVE", CLEAN_COL)
        self.btn_start.config(state="disabled", bg=BG3, fg=TEXT_DIM)
        self.btn_stop.config(state="normal", bg=THREAT_COL, fg="white",
                             activebackground="#b91c1c")
        self.session_lbl.config(text="running", fg=CLEAN_COL)
        self._set_statusbar("Monitor active — eBPF watching all syscalls system-wide.")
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
        try:
            for line in self.monitor_proc.stdout:
                line = line.rstrip()
                self._monitor_tail.append(line)
                if len(self._monitor_tail) > 40:
                    self._monitor_tail.pop(0)
                self.event_queue.put(("line", line))
        except Exception:
            pass
        rc = self.monitor_proc.poll() if self.monitor_proc else None
        self.event_queue.put(("monitor_died", rc))

    def _check_monitor_alive(self):
        if self.running and self.monitor_proc:
            if self.monitor_proc.poll() is not None:
                self.event_queue.put(("monitor_died", self.monitor_proc.returncode))
        self.root.after(2000, self._check_monitor_alive)

    # ── Log tail ──────────────────────────────────────────────────────────────

    def _start_log_tail(self):
        self.log_stop.clear()
        threading.Thread(target=self._tail_log, daemon=True).start()

    def _tail_log(self):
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
                    newer = sorted(LOGS_DIR.glob("*.jsonl"))
                    if newer and newer[-1] != log_file:
                        log_file = newer[-1]
                        f.close()
                        f = open(log_file, "r")
                        f.seek(0, 2)
                else:
                    time.sleep(0.05)

    # ── Simulation ────────────────────────────────────────────────────────────

    def _run_simulation(self, extra_args=None):
        if self.sim_proc and self.sim_proc.poll() is None:
            messagebox.showinfo("Simulator", "Simulation is already running.")
            return
        if not self.running:
            if not messagebox.askyesno("Simulator",
                    "Monitor is not running.\nDetection won't work.\nRun simulation anyway?"):
                return
        ext = self.sim_ext_var.get()
        cmd = ["python3", str(SIM_PY),
               "--files", str(self.sim_files.get()),
               "--ext", ext]
        if self.fast_var.get():
            cmd.append("--fast")
        if extra_args:
            cmd.extend(extra_args)
        try:
            self.sim_proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1)
        except FileNotFoundError:
            messagebox.showerror("Error", "simulator.py not found.")
            return
        n = self.sim_files.get()
        msg = f"⚡ Running ({n} files, ext={ext})..."
        self.sim_status.config(text=msg, fg=ACCENT2)
        self.sim_status_tab.config(text=msg, fg=ACCENT2)
        self.btn_sim.config(state="disabled", text="Running...", bg=BG4)
        self._alog(f"\n  [{self._ts()}] Simulation started — {n} files, ext={ext}\n", "info")
        self._slog(f"=== Simulation: {n} files ext={ext} ===\n", "stage")
        self.notebook.select(0)
        threading.Thread(target=self._stream_simulation, daemon=True).start()

    def _run_gonnacry_demo(self):
        self.sim_ext_var.set(".gnncry")
        self._run_simulation()

    def _run_benign_demo(self):
        if self.sim_proc and self.sim_proc.poll() is None:
            messagebox.showinfo("Simulator", "Simulation is already running.")
            return
        if not self.running:
            if not messagebox.askyesno("Simulator",
                    "Monitor is not running.\nRun benign test anyway?"):
                return
        n = self.sim_files.get()
        cmd = ["python3", str(SIM_PY), "--files", str(n), "--no-rename"]
        if self.fast_var.get():
            cmd.append("--fast")
        try:
            self.sim_proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1)
        except FileNotFoundError:
            messagebox.showerror("Error", "simulator.py not found.")
            return
        self.sim_status.config(text="▶ Benign run...", fg=CLEAN_COL)
        self._alog(f"\n  [{self._ts()}] Benign control run started ({n} files, no extension rename)\n", "clean")
        self._slog("=== Benign control run (no extension rename) ===\n", "stage")
        self.notebook.select(0)
        threading.Thread(target=self._stream_simulation, daemon=True).start()

    def _stream_simulation(self):
        try:
            for line in self.sim_proc.stdout:
                self.event_queue.put(("simline", line.rstrip()))
        except Exception:
            pass
        self.event_queue.put(("simdone", None))

    # ── Queue polling ─────────────────────────────────────────────────────────

    def _start_queue_poll(self):
        self.root.after(80, self._poll_queue)

    def _poll_queue(self):
        try:
            for _ in range(40):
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
                tag = "stage" if d.startswith("[Stage") else (
                      "ok"    if d.strip().startswith("✓") else "")
                self._slog(f"  {d}\n", tag)
        elif t == "simdone":
            self.sim_status.config(text="✓ Complete", fg=CLEAN_COL)
            self.sim_status_tab.config(text="✓ Complete", fg=CLEAN_COL)
            self.btn_sim.config(state="normal", text="⚡  RUN SIMULATION",
                                bg=ACCENT2, fg="white")
            self._alog(f"  [{self._ts()}] Simulation complete — check above for alerts.\n\n", "clean")
            self._slog("=== Simulation complete ===\n", "done")
        elif t == "monitor_died":
            if self.running:
                self._set_status("CRASHED", THREAT_COL)
                self.running = False
                self.log_stop.set()
                self.btn_start.config(state="normal", bg=CLEAN_COL, fg="#0a0a0a")
                self.btn_stop.config(state="disabled", bg=BG3, fg=TEXT_DIM)
                self.session_lbl.config(text="crashed", fg=THREAT_COL)
                rc = "unknown" if d is None else d
                self._alog(
                    f"\n  [{self._ts()}] Monitor process exited unexpectedly (exit={rc}).\n",
                    "threat")
                for line in self._monitor_tail[-12:]:
                    if line.strip():
                        self._alog(f"    {line}\n", "reason")
                tail = "\n".join(self._monitor_tail).lower()
                if "password is required" in tail or "sorry, try again" in tail:
                    messagebox.showerror("sudo Failed",
                        "sudo did not accept the password.\nClose and reopen the GUI, then try again.")
                else:
                    self._set_statusbar("Monitor stopped unexpectedly — see Live Alerts.")
                self.monitor_proc = None

    def _process_line(self, line):
        if not line.strip():
            return
        if "THREAT" in line or "WARNING" in line:
            tag = "threat" if "THREAT" in line else "warn"
            self._alog(f"{line}\n", tag)
        elif line.strip().startswith(("→", "->")):
            self._alog(f"{line}\n", "reason")
        else:
            self._alog(f"{line}\n", "dim")

    def _process_json(self, rec):
        level = rec.get("level", "")
        pid   = rec.get("pid", "?")
        comm  = rec.get("comm", "?")
        conf  = rec.get("confidence", 0.0)
        ts    = rec.get("ts", self._ts())[:19]
        reasons = rec.get("reasons", [])

        key = f"{pid}:{level}"
        now = time.time()
        if now - self._last_alert.get(key, 0) < 0.5:
            return
        self._last_alert[key] = now

        self._alert_records.append(rec)

        if level == "THREAT":
            self._alog("\n", "")
            self._alog(f"  🚨 THREAT  ", "threat")
            self._alog(f"PID={pid}  [{comm}]  conf={conf:.0%}  {ts}\n", "threat")
            for r in reasons:
                self._alog(f"     › {r}\n", "reason")
            self.threat_count.set(self.threat_count.get() + 1)
            self._seen_pids[str(pid)] = {"comm": comm, "level": level,
                                         "conf": conf, "ts": ts,
                                         "layers": "  ".join(reasons[:3])}
            self.pid_count.set(len(self._seen_pids))
            self._set_statusbar(f"🚨 THREAT: [{comm}]  PID={pid}  conf={conf:.0%}")
            self.notebook.select(0)
            self._banner.flash(f"THREAT DETECTED: [{comm}]  PID={pid}  conf={conf:.0%}")
            self._update_process_table(pid, comm, level, conf, ts, reasons)

        elif level == "WARNING":
            self._alog(f"  ⚠  WARNING  ", "warn")
            self._alog(f"PID={pid}  [{comm}]  conf={conf:.0%}  {ts}\n", "warn")
            self.warn_count.set(self.warn_count.get() + 1)
            self._seen_pids[str(pid)] = {"comm": comm, "level": level,
                                         "conf": conf, "ts": ts,
                                         "layers": "  ".join(reasons[:2])}
            self.pid_count.set(len(self._seen_pids))
            self._update_process_table(pid, comm, level, conf, ts, reasons)

        self._append_log_viewer(json.dumps(rec) + "\n", level)

    def _update_process_table(self, pid, comm, level, conf, ts, reasons):
        tag = "threat" if level == "THREAT" else "warn"
        layer_str = "  ".join(reasons[:3])
        self.proc_tree.insert("", 0,
            values=(pid, comm, level, f"{conf:.0%}", ts, layer_str),
            tags=(tag,))

    # ── Log viewer ────────────────────────────────────────────────────────────

    def _refresh_log_viewer(self):
        if not LOGS_DIR.exists():
            return
        files = sorted(LOGS_DIR.glob("*.jsonl"))
        if not files:
            return
        self.log_viewer.config(state="normal")
        self.log_viewer.delete("1.0", "end")
        try:
            for line in files[-1].read_text().splitlines():
                try:
                    rec = json.loads(line)
                    lvl = rec.get("level", "")
                    tag = "threat" if lvl == "THREAT" else ("warn" if lvl == "WARNING" else "")
                    txt = json.dumps(rec) + "\n"
                    if tag:
                        self.log_viewer.insert("end", txt, tag)
                    else:
                        self.log_viewer.insert("end", txt)
                except Exception:
                    self.log_viewer.insert("end", line + "\n")
        except Exception:
            pass
        self.log_viewer.see("end")
        self.log_viewer.config(state="disabled")

    def _append_log_viewer(self, text, level=""):
        tag = "threat" if level == "THREAT" else ("warn" if level == "WARNING" else "")
        self.log_viewer.config(state="normal")
        if tag:
            self.log_viewer.insert("end", text, tag)
        else:
            self.log_viewer.insert("end", text)
        self.log_viewer.config(state="disabled")

    # ── Uptime timer ──────────────────────────────────────────────────────────

    def _start_uptime_timer(self):
        self.root.after(1000, self._update_uptime)

    def _update_uptime(self):
        if self.running and self._start_time:
            e = int(time.time() - self._start_time)
            h, r = divmod(e, 3600)
            m, s = divmod(r, 60)
            self.uptime_str.set(f"{h:02d}:{m:02d}:{s:02d}")
        else:
            self.uptime_str.set("--:--:--")
        self.root.after(1000, self._update_uptime)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _alog(self, text, tag=""):
        self.alert_log.config(state="normal")
        if tag:
            self.alert_log.insert("end", text, tag)
        else:
            self.alert_log.insert("end", text)
        self.alert_log.see("end")
        self.alert_log.config(state="disabled")

    def _slog(self, text, tag=""):
        self.sim_output.config(state="normal")
        if tag:
            self.sim_output.insert("end", text, tag)
        else:
            self.sim_output.insert("end", text)
        self.sim_output.see("end")
        self.sim_output.config(state="disabled")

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

    def _copy_alerts(self):
        content = self.alert_log.get("1.0", "end")
        self.root.clipboard_clear()
        self.root.clipboard_append(content)
        self._set_statusbar("Alert feed copied to clipboard.")

    def _clear_process_table(self):
        for item in self.proc_tree.get_children():
            self.proc_tree.delete(item)

    def _reset_stats(self):
        self.threat_count.set(0)
        self.warn_count.set(0)
        self.pid_count.set(0)
        self._seen_pids.clear()
        self._last_alert.clear()
        self._alert_records.clear()
        self._clear_process_table()

    def _export_log(self):
        if not self._alert_records:
            messagebox.showinfo("Export", "No alert records to export yet.")
            return
        path = BASE_DIR / f"export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jsonl"
        try:
            with open(path, "w") as f:
                for rec in self._alert_records:
                    f.write(json.dumps(rec) + "\n")
            self._set_statusbar(f"Exported {len(self._alert_records)} records → {path.name}")
            messagebox.showinfo("Export", f"Saved {len(self._alert_records)} records to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))

    def _ts(self):
        return datetime.now().strftime("%H:%M:%S")

    def on_close(self):
        if self.running:
            if messagebox.askyesno("Quit", "Monitor is running. Stop it and quit?"):
                self._stop_monitor()
                self.root.destroy()
        else:
            self.root.destroy()


# ── Entry point ──────────────────────────────────────────────────────────────

def main():
    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", 1.2)
    except Exception:
        pass

    app = RansomShieldGUI(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)

    root.update_idletasks()
    sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
    w,  h  = root.winfo_width(),       root.winfo_height()
    root.geometry(f"+{(sw-w)//2}+{(sh-h)//2}")
    root.mainloop()


if __name__ == "__main__":
    main()
