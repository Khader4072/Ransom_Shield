#!/usr/bin/env python3
"""
ransom_shield.py
----------------
Main Entry Point — Ransom Shield

Project: Ransom Shield: Intelligent Ransomware Detection
         through Real-Time Behavioral Analysis
College: LBS College of Engineering
Dept:    BTech Information Technology

Team:
  Abdul Khader A  (KSD22IT001)
  Devika H        (KSD22IT011)
  Hanna Fathima   (KSD22IT016)
  Khadeejath Jumana K A (KSD22IT021)

Guide:      Dr. Sulphikar A
Coordinator: Dr. Anver S.R

────────────────────────────────────────────────────────────
Architecture (matches Proposed Architecture slide):
────────────────────────────────────────────────────────────

  ┌─────────────────────────────────────────────────────────┐
  │  User Space (Linux OS) — Applications / Processes       │
  └────────────────────┬────────────────────────────────────┘
                       │ syscalls
  ┌────────────────────▼────────────────────────────────────┐
  │  Kernel Space — eBPF Programs (bpf/rs_probes.c)         │
  │   File Open Monitor │ Write Monitor │ Rename Monitor    │
  │   Unlink Monitor    │ Syscall Hooks (connect)           │
  └────────────────────┬────────────────────────────────────┘
                       │ eBPF Maps & Perf Buffers
  ┌────────────────────▼────────────────────────────────────┐
  │  Event Pipeline — Userspace Collector (Module 2)        │
  │   → Feature Extraction                                  │
  └──────┬─────────────┬──────────────────┬────────────────┘
         │             │                  │
  ┌──────▼──────┐ ┌────▼─────────┐ ┌─────▼──────────┐
  │  Signature  │ │  Behavioral  │ │   ML Engine    │
  │  Detection  │ │  Detection   │ │ (Random Forest)│
  │  Module 4   │ │  Module 3    │ │  Module 5      │
  └──────┬──────┘ └────┬─────────┘ └─────┬──────────┘
         │             │                  │
  ┌──────▼─────────────▼──────────────────▼────────────────┐
  │  Decision Engine — Module 6                             │
  └────────────────────┬────────────────────────────────────┘
                       │
  ┌────────────────────▼────────────────────────────────────┐
  │  Alert & Response — Module 7                            │
  │   Alert Generator │ Logger │ (Optional: Process Killer) │
  └─────────────────────────────────────────────────────────┘

Usage:
    sudo python3 ransom_shield.py                   # monitor all processes
    sudo python3 ransom_shield.py --verbose         # print every event
    sudo python3 ransom_shield.py --pid 1234        # monitor one PID
    sudo python3 ransom_shield.py --kill            # kill on THREAT (root only)
    python3 ransom_shield.py --generate-data        # generate training data
    python3 ransom_shield.py --train                # train ML model
"""

import argparse
import ctypes
import os
import signal
import sys
import time
from pathlib import Path
from typing import Dict, Tuple
# ── Ensure project root is on sys.path ───────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent))

# ── BCC import ────────────────────────────────────────────────────────────────
try:
    from bcc import BPF
except ImportError:
    sys.exit(
        "[ERROR] BCC Python bindings not found.\n"
        "Install:  sudo apt install python3-bpfcc linux-headers-$(uname -r)"
    )

# ── Ransom Shield modules ─────────────────────────────────────────────────────
from modules.shield_types        import RSEvent
from modules.event_collector     import EventCollector
from modules.behavioral_detector import BehavioralDetector
from modules.signature_detector  import SignatureDetector, load_hash_database
from modules.ml_detector         import MLDetector, MLResult
from modules.decision_engine     import DecisionEngine
from modules.alert_logger        import AlertLogger


# ── CLI ───────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Ransom Shield — Intelligent Ransomware Detection",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--verbose",       action="store_true",  help="Print all events, not just alerts")
    p.add_argument("--log-dir",       default="logs",       help="Directory for JSONL log files")
    p.add_argument("--pid",           type=int, default=None, help="Monitor a specific PID only")
    p.add_argument("--kill",          action="store_true",  help="Kill process on THREAT (requires root)")
    p.add_argument("--bpf-src",       default="bpf/rs_probes.c", help="Path to eBPF C source")
    p.add_argument("--generate-data", action="store_true",  help="Generate ML training data and exit")
    p.add_argument("--train",         action="store_true",  help="Train XGBoost model and exit")
    return p.parse_args()


# ── Training helper ───────────────────────────────────────────────────────────

def run_training():
    """Load generated dataset and train the ML model."""
    import csv, numpy as np

    X_path = "data/training_dataset.csv"
    y_path = "data/training_labels.csv"

    if not os.path.exists(X_path):
        sys.exit("[ERROR] No dataset found. Run: python3 ransom_shield.py --generate-data")

    with open(X_path) as f:
        reader = csv.reader(f)
        next(reader)  # skip header
        X = [[float(v) for v in row] for row in reader]

    with open(y_path) as f:
        reader = csv.reader(f)
        next(reader)
        y = [int(row[0]) for row in reader]

    print(f"[TRAIN] Loaded {len(X)} samples ({sum(y)} ransomware, {len(y)-sum(y)} benign)")

    ml = MLDetector()
    ml.train(X, y, save=True)
    print("[TRAIN] Done. Restart ransom_shield.py to use the trained model.")


# ── Main monitor loop ─────────────────────────────────────────────────────────

_running = True

def _stop_signal(sig, frame):
    global _running
    _running = False



# ── Path-based Process Verification (ADDED FOR FALSE POSITIVE FIX) ───────────
_verified_safe_pids = {}
WHITELIST_COMMS = frozenset({
    # system daemons
    "systemd", "systemd-journal", "systemd-udevd", "systemd-resolved",
    "systemd-logind", "systemd-timesyn",
    "journald", "rsyslogd", "syslogd",
    "dbus-daemon", "dbus-broker", "dbus-launch",
    "debian-sa1", "sa1", "sysstat",
    # desktop / display & compositors
    "gnome-shell", "gnome-session", "gnome-keyring-d",
    "Xorg", "Xwayland", "kwin_wayland", "kwin_x11", "plasmashell",
    "mutter", "compiz", "picom", "compositor",
    # browsers & renderers + video acceleration
    "Renderer", "Chrome_ChildIOT", "chrome", "chromium",
    "chromium-browser", "firefox", "firefox-esr",
    "Web Content", "WebExtensions", "Isolated Web Co",
    "LS Thread", "CrBrowserMain", "CrRendererMain",
    "vaapitest", "vaapi", "vainfo",
    # package managers & updates
    "apt", "apt-get", "dpkg", "snap", "flatpak",
    # file indexing & search
    "updatedb", "mlocate", "tracker", "tracker-miner",
    "baloo_file", "baloo_file_ext",
    # editors / IDEs / dev tools (git, build tools)
    "code", "clangd", "gopls", "node", "git", "make", "ninja",
    "cc1", "cc1plus", "ld", "as", "ar",
    # shells
    "bash", "sh", "zsh", "fish",
    # auth / ssh / polkit
    "sshd", "sudo", "polkit", "pkexec",
    # media & video
    "pulseaudio", "pipewire", "wireplumber", "ffmpeg", "vlc", "mpv",
    # browser threads (full list)
    "Chrome_IOThread", "Chrome_FileThre", "Chrome_CacheThre",
    "ThreadPoolForeg", "ThreadPoolSingl", "CompositorTileW",
    "Compositor", "VizCompositorTh", "Media", "AudioOutputDevi",
    "NetworkService", "DOMStorageThrea", "ServiceWorkerTh",
    "Socket Thread", "Cache2 I/O", "DOM Worker", "StreamTrans",
    "QuotaManager IO",
    # common desktop helpers
    "gvfsd", "nautilus", "dolphin", "thunar", "pcmanfm",
    "zeitgeist", "zeitgeist-daemon",
})

def is_safe_process(pid: int, comm: str) -> bool:
    """
    Verify a process is truly safe by checking executable path.
    Prevents malware from spoofing process names.
    """
    # Check cache first
    if pid in _verified_safe_pids:
        return _verified_safe_pids[pid]
    
    # If not a whitelisted name, it's not safe
    if comm not in WHITELIST_COMMS:
        _verified_safe_pids[pid] = False
        return False
    
    # Try to verify executable path
    try:
        exe_path = os.readlink(f"/proc/{pid}/exe")
        
        # Broad legitimate paths (most system & packaged apps)
        SAFE_PATHS = (
            "/usr/bin/", "/usr/lib/", "/usr/libexec/",
            "/opt/", "/snap/", "/flatpak/", "/app/",
        )
        
        is_safe = any(exe_path.startswith(path) for path in SAFE_PATHS)
        _verified_safe_pids[pid] = is_safe
        return is_safe
        
    except (FileNotFoundError, PermissionError, OSError):
        # Can't verify - assume unsafe
        _verified_safe_pids[pid] = False
        return False


# ── Activity-based Trusted Process System (NEW) ─────────────────────────────
_trusted_pids: Dict[int, int] = {}          # pid → clean_event_count
TRUSTED_THRESHOLD = 40                      # after 40 clean analyses → trust
TRUSTED_RECHECK_INTERVAL = 300              # re-check every 5 minutes

def is_trusted_process(pid: int) -> bool:
    """Return True if process has shown consistent clean behavior."""
    if pid not in _trusted_pids:
        return False
    return _trusted_pids[pid] >= TRUSTED_THRESHOLD

def update_trusted_status(pid: int, is_clean: bool):
    """Update trust counter for a process."""
    if pid not in _trusted_pids:
        _trusted_pids[pid] = 0
    
    if is_clean:
        _trusted_pids[pid] += 1
    else:
        # Reset trust on any threat/warning
        _trusted_pids[pid] = 0


# ── ML throttle: limit expensive ML inference per PID ────────────────────────
# Only run full ML inference once every ML_INTERVAL seconds per PID.
# Between calls we reuse the last MLResult (cheap).  This eliminates the
# primary source of lag when many benign PIDs generate high event volume.
ML_INTERVAL = 2.0    # seconds between ML calls for the same PID
_last_ml_time:   Dict[int, float]    = {}   # pid → last ML inference time
_last_ml_result: Dict[int, object]   = {}   # pid → last MLResult


def _needs_immediate_ml(features) -> bool:
    """
    Fast pre-screen: return True if there are ANY signals worth running ML on.
    This skips ML entirely for zero-activity windows (pure I/O passthrough
    from browsers, daemons, etc.) — the biggest source of lag.
    """
    return (
        features.ransom_renames  >= 1   or
        features.kill_calls      >= 1   or
        features.suspicious_conns >= 1  or
        features.write_bursts    >= 3   or
        features.renames         >= 10  or
        features.truncations     >= 8   or
        features.deletions       >= 15  or
        features.chmods          >= 8   or
        features.mmap_writes     >= 30
    )


def main():
    args = parse_args()

    # Non-monitor modes
    if args.generate_data:
        from sandbox.generate_dataset import generate
        generate()
        return

    if args.train:
        run_training()
        return

    # Runtime requires root (eBPF)
    if os.geteuid() != 0:
        sys.exit("[ERROR] eBPF requires root. Run with: sudo python3 ransom_shield.py")

    # ── Initialise all modules ────────────────────────────────────────────────
    log     = AlertLogger(log_dir=args.log_dir, verbose=args.verbose, enable_kill=args.kill)
    collect = EventCollector()
    sig_det = SignatureDetector()
    beh_det = BehavioralDetector()
    ml_det  = MLDetector()
    engine  = DecisionEngine()
    
    # Load optional hash database
    load_hash_database("data/known_hashes.txt")

    # ── Load eBPF program ─────────────────────────────────────────────────────
    src = Path(args.bpf_src)
    if not src.exists():
        sys.exit(f"[ERROR] eBPF source not found: {args.bpf_src}")
    log.info("Loading eBPF kernel probes…")
    try:
        bpf = BPF(text=src.read_text())
        log.info("Probes attached successfully.")
    except Exception as e:
        log.error(f"Failed to load eBPF program: {e}")
        log.error("Common causes:")
        log.error("  1. Kernel version too old (need >= 4.4)")
        log.error("  2. CONFIG_BPF not enabled in kernel")
        log.error("  3. Missing kernel headers: sudo apt install linux-headers-$(uname -r)")
        log.error("  4. Insufficient permissions (run with sudo)")
        sys.exit(1)
    
    # ── PIDs and process names to never flag ─────────────────────────────────
    SELF_PID  = os.getpid()
    SELF_PPID = os.getppid()

    # ── Perf buffer callback ──────────────────────────────────────────────────
    def on_event(_cpu, data, _size):
        ev = ctypes.cast(data, ctypes.POINTER(RSEvent)).contents

        # ── Self-filter: never analyse the monitor process itself ─────────────
        if ev.pid == SELF_PID or ev.pid == SELF_PPID:
            return

        # ── Whitelist: verify path too (prevents name spoof bypass) ──────────
        comm = getattr(ev, 'comm_str', '')
        if is_safe_process(ev.pid, comm):
            return

        # ── Smarter filtering: Trusted processes (activity-based) ────────────
        # After a process shows consistent clean behavior, we reduce analysis
        if is_trusted_process(ev.pid):
            return

        # ── PID filter: if --pid was given, only watch that PID ───────────────
        if args.pid and ev.pid != args.pid:
            return

        # Module 2: Feature extraction
        features = collect.ingest(ev)

        # Module 4: Signature detection (per-event, fast path — always runs)
        sig_result = sig_det.analyze(ev)

        # Module 3: Behavioral detection (per-window feature vector — always runs,
        #            lightweight threshold checks only)
        beh_result = beh_det.analyze(features)

        # Module 5: ML detection — throttled to avoid lag on benign processes.
        # Strategy:
        #   a) If signature or behavioral already flagged → run ML immediately
        #      for authoritative verdict (simulator path).
        #   b) If there are any suspicious feature signals → run ML immediately.
        #   c) Otherwise → reuse last cached result if within ML_INTERVAL,
        #      or run ML but only if the feature vector has *any* activity.
        pid   = ev.pid
        now_t = time.time()
        needs_fresh = (
            sig_result.is_flagged
            or beh_result.is_flagged
            or _needs_immediate_ml(features)
            or (now_t - _last_ml_time.get(pid, 0)) >= ML_INTERVAL
        )

        if needs_fresh:
            ml_result = ml_det.predict(features)
            _last_ml_time[pid]   = now_t
            _last_ml_result[pid] = ml_result
        else:
            # Reuse cached result — benign zero-signal window, skip heavy inference
            ml_result = _last_ml_result.get(
                pid,
                MLResult(pid=pid, comm=features.comm,
                         label=0, confidence=1.0, proba_ransom=0.0,
                         verdict="CLEAN", model_used="Cached")
            )

        # Module 6: Decision engine — fuse all three
        decision = engine.evaluate(features, sig_result, beh_result, ml_result)

        # Update trusted process status (activity-based filtering)
        is_clean = not decision.is_flagged
        update_trusted_status(ev.pid, is_clean)

        # Module 7: Alert & logging — only show THREAT and WARNING, skip CLEAN
        if decision.is_flagged or args.verbose:
            log.decision(decision)

    def on_lost(*args):
        """
        BCC changed lost_cb's signature across versions:
        some call lost_cb(lost), others call lost_cb(cpu, lost).
        Accept both so dropped perf-buffer events do not spam tracebacks.
        """
        lost = args[-1] if args else 0
        log.warn(f"Lost {lost} events in perf buffer")

    bpf["rs_events"].open_perf_buffer(on_event, lost_cb=on_lost, page_cnt=2048)

    if args.pid:
        log.info(f"Monitoring PID {args.pid} only.")
    else:
        log.info("Monitoring all processes system-wide.")

    if args.kill:
        log.warn("KILL mode enabled — THREAT processes will be terminated!")

    log.info("Press Ctrl-C to stop.\n")

    # ── Graceful shutdown ─────────────────────────────────────────────────────
    signal.signal(signal.SIGINT,  _stop_signal)
    signal.signal(signal.SIGTERM, _stop_signal)

    PURGE_INTERVAL = 60
    last_purge     = time.time()

    while _running:
        try:
            bpf.perf_buffer_poll(timeout=200)
        except KeyboardInterrupt:
            break

        now = time.time()
        if now - last_purge >= PURGE_INTERVAL:
            collect.purge_stale()
            engine.purge_stale()
            sig_det.purge_stale()        # Clear entropy counts + open path cache
            _verified_safe_pids.clear()  # Clear path verification cache
            # Purge ML throttle caches for dead PIDs
            live_pids = set()
            try:
                live_pids = {int(p) for p in os.listdir('/proc') if p.isdigit()}
            except OSError:
                pass
            for dead in list(_last_ml_time.keys()):
                if dead not in live_pids:
                    _last_ml_time.pop(dead, None)
                    _last_ml_result.pop(dead, None)
            last_purge = now

    # ── Shutdown summary ──────────────────────────────────────────────────────
    log.info("Shutting down Ransom Shield…")
    log.close()

    snap = engine.summary()
    print("\n── Process Threat Summary ─────────────────────────────────────")
    if not snap:
        print("  (no processes recorded)")
    else:
        total_t = sum(h.total_threats  for h in snap.values())
        total_w = sum(h.total_warnings for h in snap.values())
        print(f"  Total THREAT alerts  : {total_t}")
        print(f"  Total WARNING alerts : {total_w}")
        print(f"  Processes monitored  : {len(snap)}")
        print()
        for pid, h in sorted(snap.items(), key=lambda x: -(x[1].total_threats + x[1].total_warnings)):
            if h.total_threats + h.total_warnings > 0:
                bar = "█" * h.total_threats + "░" * h.total_warnings
                print(f"  PID {pid:6d}  {h.comm:20s}  T={h.total_threats}  W={h.total_warnings}  {bar}")
    print("────────────────────────────────────────────────────────────────\n")


if __name__ == "__main__":
    main()
