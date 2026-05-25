"""
alert_logger.py
---------------
Module 7: Alert & Response Module

Project: Ransom Shield

Handles all output from the Decision Engine:
  1. Coloured real-time console alerts (TTY)
  2. Structured JSONL log file (one JSON object per line)
  3. Optional: process termination hook (disabled by default)

Console colour scheme:
  THREAT  → Red  + Bold
  WARNING → Yellow + Bold
  INFO    → Green
  EVENT   → Grey (verbose mode only)
"""

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from modules.decision_engine import DecisionRecord, ALERT_THREAT, ALERT_WARNING

# ── ANSI colours ──────────────────────────────────────────────────────────────

R = "\033[0m"         # reset
BOLD      = "\033[1m"
RED       = "\033[31m"
YELLOW    = "\033[33m"
GREEN     = "\033[32m"
CYAN      = "\033[36m"
MAGENTA   = "\033[35m"
GREY      = "\033[90m"
BG_RED    = "\033[41m"

_LEVEL_COLOUR = {
    ALERT_THREAT:  BG_RED  + BOLD,
    ALERT_WARNING: YELLOW  + BOLD,
    "INFO":        GREEN,
    "EVENT":       GREY,
}

_BANNER = f"""
{CYAN}{BOLD}
 ██████╗  █████╗ ███╗   ██╗███████╗ ██████╗ ███╗   ███╗
 ██╔══██╗██╔══██╗████╗  ██║██╔════╝██╔═══██╗████╗ ████║
 ██████╔╝███████║██╔██╗ ██║███████╗██║   ██║██╔████╔██║
 ██╔══██╗██╔══██║██║╚██╗██║╚════██║██║   ██║██║╚██╔╝██║
 ██║  ██║██║  ██║██║ ╚████║███████║╚██████╔╝██║ ╚═╝ ██║
 ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝     ╚═╝
         {R}{BOLD}SHIELD{R}{CYAN} — Intelligent Ransomware Detection{R}
          LBS College of Engineering · BTech IT
"""


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class AlertLogger:
    """
    Dual-output logger for Ransom Shield.
    Writes human-readable colour alerts to stdout and
    machine-readable JSONL to a log file.
    """

    def __init__(self, log_dir: str = "logs", verbose: bool = False,
                 enable_kill: bool = False):
        self.verbose     = verbose
        self.enable_kill = enable_kill
        self._log_dir    = Path(log_dir)
        self._log_dir.mkdir(parents=True, exist_ok=True)

        stamp         = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._logpath = self._log_dir / f"ransom_shield_{stamp}.jsonl"
        self._fh      = open(self._logpath, "a", buffering=1)

        print(_BANNER)
        self.info(f"Log file → {self._logpath}")

    # ── Public interface ──────────────────────────────────────────────────────

    def decision(self, record: DecisionRecord):
        """Log a complete Decision Engine verdict."""
        entry = {
            "ts":           _ts(),
            "level":        record.alert_level,
            "pid":          record.pid,
            "uid":          record.uid,
            "comm":         record.comm,
            "confidence":   round(record.combined_conf, 3),
            "reasons":      record.reasons,
            "sig_verdict":  record.sig_result.verdict  if record.sig_result  else "N/A",
            "beh_verdict":  record.beh_result.verdict  if record.beh_result  else "N/A",
            "ml_verdict":   record.ml_result.verdict   if record.ml_result   else "N/A",
            "ml_model":     record.ml_result.model_used if record.ml_result  else "N/A",
        }
        self._write_json(entry)

        if record.is_flagged or self.verbose:
            self._print_decision(record)

        # Optional process kill
        if self.enable_kill and record.is_threat:
            self._kill_process(record.pid, record.comm)

    def info(self, msg: str):
        self._write_json({"ts": _ts(), "level": "INFO", "msg": msg})
        print(f"{GREY}[{_ts()}]{R} {GREEN}[INFO]{R}  {msg}")

    def warn(self, msg: str):
        self._write_json({"ts": _ts(), "level": "WARN", "msg": msg})
        print(f"{GREY}[{_ts()}]{R} {YELLOW}[WARN]{R}  {msg}")

    def close(self):
        self._fh.close()

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _print_decision(self, record: DecisionRecord):
        colour  = _LEVEL_COLOUR.get(record.alert_level, GREY)
        lv      = f"{colour}[{record.alert_level:^7}]{R}"
        pid_s   = f"{CYAN}PID={record.pid}{R}"
        comm_s  = f"{MAGENTA}{record.comm}{R}"
        conf_s  = f"conf={YELLOW}{record.combined_conf:.2f}{R}"

        layer_s = (
            f"SIG={record.sig_result.verdict[:1] if record.sig_result else '?'} "
            f"BEH={record.beh_result.verdict[:1] if record.beh_result else '?'} "
            f"ML={record.ml_result.verdict[:1]   if record.ml_result  else '?'}"
        )

        print(f"{GREY}[{_ts()}]{R} {lv} {pid_s} {comm_s}  {conf_s}  [{layer_s}]")

        if record.is_threat or self.verbose:
            for reason in record.reasons:
                print(f"  {GREY}→{R} {reason}")

    def _write_json(self, obj: dict):
        try:
            self._fh.write(json.dumps(obj) + "\n")
        except Exception:
            pass

    def _kill_process(self, pid: int, comm: str):
        """Send SIGKILL to the flagged process (requires --kill flag)."""
        import signal
        try:
            os.kill(pid, signal.SIGKILL)
            msg = f"Process KILLED: PID={pid} comm={comm}"
            self._write_json({"ts": _ts(), "level": "ACTION", "msg": msg, "pid": pid})
            print(f"{BG_RED}{BOLD}[ACTION]{R} {msg}")
        except ProcessLookupError:
            pass
        except PermissionError:
            self.warn(f"Permission denied killing PID={pid} — run as root?")
