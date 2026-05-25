"""
event_collector.py
------------------
Module 2: Userspace Event Collector & Feature Extractor

Project: Ransom Shield

Responsibilities:
  1. Receives raw eBPF events from the perf ring buffer
  2. Aggregates events per process within a sliding time window
  3. Extracts the behavioral feature vector used by all 3 detection layers

Feature vector (per process, per window):
  - file_opens          : number of write-intent file opens
  - unique_files        : count of distinct file paths touched
  - write_bursts        : number of 512 KB write burst events
  - total_bytes_written : cumulative bytes written (latest reading)
  - renames             : total rename operations
  - ransom_renames      : renames to known ransomware extensions
  - deletions           : unlink operations
  - net_connections     : outbound connect() calls
  - suspicious_conns    : connections to suspicious ports
  - truncations         : ftruncate/truncate calls (file zeroing)
  - chmods              : permission-reducing chmod calls
  - mmap_writes         : writable file-backed mmap calls
  - sendfile_calls      : sendfile bulk copy calls
  - child_procs         : clone/fork calls (parallel workers)
  - kill_calls          : kill() targeting other processes
  - open_rate           : file_opens / window_seconds
  - rename_ratio        : renames / max(file_opens, 1)
  - delete_ratio        : deletions / max(file_opens, 1)
"""

import time
import os
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Deque

from modules.shield_types import (RSEvent,
    EVT_OPEN, EVT_WRITE, EVT_RENAME, EVT_UNLINK, EVT_CONNECT,
    EVT_TRUNCATE, EVT_CHMOD, EVT_MMAP, EVT_SENDFILE, EVT_CLONE, EVT_KILL)

# ── Ransomware extension signatures ──────────────────────────────────────────

RANSOM_EXTENSIONS = frozenset({
    ".locked", ".crypt", ".enc", ".encrypted", ".crypted",
    ".locky",  ".zepto", ".cerber", ".wnry",    ".wncry",
    ".sage",   ".globe", ".dharma", ".onion",   ".pay2me",
    ".WNCRY",  ".LOCKED", ".CRYPT", ".ENC",     ".crypto",
    ".ncrt",   ".encrt", ".NCRT",   ".ENCRT",
    ".crypz",  ".fucked", ".ecc",   ".ezz",     ".exx",
    ".vvv",    ".micro",  ".thor",  ".aesir",   ".zzzzz",
    ".lockbit", ".lockbit3", ".conti",  ".babuk",  ".avoslinux",
    ".blackcat", ".alphv",   ".play",   ".akira",  ".medusa",
    ".blackbasta", ".noname", ".clop",  ".ci0p",   ".royal",
    ".hive",   ".darkside", ".revil",  ".sodinokibi",
    ".ryuk",   ".cuba",     ".lorenz", ".diavol", ".atomsilo",
    ".redeemer", ".snatch",  ".mount", ".yanluowang",
    ".gnncry",   ".GNNCRY",
    ".maze",     ".MAZE",
    ".petya",    ".nopetya",
})

SUSPICIOUS_PORTS = frozenset({
    4444, 1337, 31337, 6666, 8888, 9001, 9002,
    12345, 54321, 666, 1234, 7777, 5555,
})

WINDOW_SECONDS = 10.0    # sliding window size


@dataclass
class FeatureVector:
    """Behavioral snapshot of a process over the current time window."""
    pid:                  int   = 0
    comm:                 str   = ""
    uid:                  int   = 0

    file_opens:           int   = 0
    unique_files:         int   = 0
    write_bursts:         int   = 0
    total_bytes_written:  int   = 0
    renames:              int   = 0
    ransom_renames:       int   = 0
    deletions:            int   = 0
    net_connections:      int   = 0
    suspicious_conns:     int   = 0
    # new extended features
    truncations:          int   = 0   # ftruncate/truncate — file zeroing
    chmods:               int   = 0   # permission-reducing chmod
    mmap_writes:          int   = 0   # writable file-backed mmap
    sendfile_calls:       int   = 0   # sendfile bulk copy
    child_procs:          int   = 0   # clone/fork (parallel workers)
    kill_calls:           int   = 0   # kill() targeting other processes

    # Derived ratios (computed on demand)
    @property
    def open_rate(self) -> float:
        return self.file_opens / WINDOW_SECONDS

    @property
    def rename_ratio(self) -> float:
        return self.renames / max(self.file_opens, 1)

    @property
    def delete_ratio(self) -> float:
        return self.deletions / max(self.file_opens, 1)

    def as_ml_vector(self) -> List[float]:
        """Return numeric feature list for ML model input."""
        return [
            float(self.file_opens),
            float(self.unique_files),
            float(self.write_bursts),
            float(self.total_bytes_written / (1024 * 1024)),  # in MB
            float(self.renames),
            float(self.ransom_renames),
            float(self.deletions),
            float(self.net_connections),
            float(self.suspicious_conns),
            float(self.truncations),
            float(self.chmods),
            float(self.mmap_writes),
            float(self.sendfile_calls),
            float(self.child_procs),
            float(self.kill_calls),
            self.open_rate,
            self.rename_ratio,
            self.delete_ratio,
        ]

    ML_FEATURE_NAMES = [
        "file_opens", "unique_files", "write_bursts", "bytes_written_mb",
        "renames", "ransom_renames", "deletions", "net_connections",
        "suspicious_conns", "truncations", "chmods", "mmap_writes",
        "sendfile_calls", "child_procs", "kill_calls",
        "open_rate", "rename_ratio", "delete_ratio",
    ]


@dataclass
class _ProcessWindow:
    """Internal sliding-window state for a single PID."""
    pid:   int
    comm:  str
    uid:   int

    # Ring of (timestamp, event_type, path, aux) tuples within the window.
    # aux carries type-specific scalar context (e.g. dst_port for CONNECT).
    events: Deque = field(default_factory=deque)

    # Raw counters (lifetime, not windowed — used by heuristics)
    total_opens:          int = 0
    total_writes:         int = 0
    total_renames:        int = 0
    total_ransom_renames: int = 0
    total_deletions:      int = 0
    total_connects:       int = 0
    total_susp_conns:     int = 0
    bytes_written:        int = 0
    # new counters
    total_truncations:    int = 0
    total_chmods:         int = 0
    total_mmap_writes:    int = 0
    total_sendfiles:      int = 0
    total_clones:         int = 0
    total_kills:          int = 0

    # Windowed counters (incremental for O(1) per-event performance)
    win_opens:          int = 0
    win_writes:         int = 0
    win_renames:        int = 0
    win_ransom_renames: int = 0
    win_deletions:      int = 0
    win_conns:          int = 0
    win_susp_conns:     int = 0
    win_truncs:         int = 0
    win_chmods:         int = 0
    win_mmaps:          int = 0
    win_sendfiles:      int = 0
    win_clones:         int = 0
    win_kills:          int = 0

    unique_paths: set = field(default_factory=set)

    def prune(self):
        """Remove events older than WINDOW_SECONDS. Also maintains win_* counters."""
        cutoff = time.time() - WINDOW_SECONDS
        while self.events and self.events[0][0] < cutoff:
            _, etype, path, aux = self.events.popleft()
            if etype == EVT_OPEN:
                self.win_opens -= 1
            elif etype == EVT_WRITE:
                self.win_writes -= 1
            elif etype == EVT_RENAME:
                self.win_renames -= 1
                dst = (path or "").lower()
                _, ext = os.path.splitext(dst)
                if ext in RANSOM_EXTENSIONS:
                    self.win_ransom_renames -= 1
            elif etype == EVT_UNLINK:
                self.win_deletions -= 1
            elif etype == EVT_CONNECT:
                self.win_conns -= 1
                if int(aux) in SUSPICIOUS_PORTS:
                    self.win_susp_conns -= 1
            elif etype == EVT_TRUNCATE:
                self.win_truncs -= 1
            elif etype == EVT_CHMOD:
                self.win_chmods -= 1
            elif etype == EVT_MMAP:
                self.win_mmaps -= 1
            elif etype == EVT_SENDFILE:
                self.win_sendfiles -= 1
            elif etype == EVT_CLONE:
                self.win_clones -= 1
            elif etype == EVT_KILL:
                self.win_kills -= 1
        self.unique_paths = {
            path for _, _, path, _ in self.events
            if path
        }

class EventCollector:
    """
    Receives RSEvent objects from the perf buffer callback,
    maintains per-process sliding windows, and exposes
    feature vectors for the detection layers.
    """

    def __init__(self):
        self._windows: Dict[int, _ProcessWindow] = {}

    # ── Public API ────────────────────────────────────────────────────────────

    def ingest(self, ev: RSEvent) -> FeatureVector:
        """
        Record one kernel event and return the current feature vector
        for the originating process.
        """
        win = self._get_or_create(ev.pid, ev.comm_str, ev.uid)
        self._update(win, ev)
        return self._extract(win)

    def get_features(self, pid: int) -> Optional[FeatureVector]:
        """Return latest feature vector for a PID, or None."""
        win = self._windows.get(pid)
        return self._extract(win) if win else None

    def purge_stale(self, max_age: float = 120.0):
        """Remove windows for processes inactive for max_age seconds."""
        now = time.time()
        stale = [
            pid for pid, w in self._windows.items()
            if w.events and now - w.events[-1][0] > max_age
            or not w.events and now > max_age  # never had events
        ]
        for pid in stale:
            del self._windows[pid]

    def all_features(self) -> Dict[int, FeatureVector]:
        return {pid: self._extract(w) for pid, w in self._windows.items()}

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _get_or_create(self, pid: int, comm: str, uid: int) -> _ProcessWindow:
        if pid not in self._windows:
            self._windows[pid] = _ProcessWindow(pid=pid, comm=comm, uid=uid)
        w = self._windows[pid]
        w.comm = comm  # update in case of PID reuse
        return w

    def _update(self, win: _ProcessWindow, ev: RSEvent):
        now = time.time()
        win.prune()
        event_path = ev.path_src_str
        event_aux = 0
        if ev.event_type == EVT_RENAME:
            event_path = ev.path_dst_str
        elif ev.event_type == EVT_CONNECT:
            event_aux = int(ev.dst_port)
        win.events.append((now, ev.event_type, event_path, event_aux))

        # Increment BOTH lifetime totals AND window counters
        if ev.event_type == EVT_OPEN:
            win.total_opens += 1
            win.win_opens += 1
            if ev.path_src_str:
                win.unique_paths.add(ev.path_src_str)

        elif ev.event_type == EVT_WRITE:
            win.total_writes += 1
            win.win_writes += 1
            win.bytes_written = ev.bytes_written

        elif ev.event_type == EVT_RENAME:
            win.total_renames += 1
            win.win_renames += 1
            dst = ev.path_dst_str.lower()
            _, ext = os.path.splitext(dst)
            if ext in RANSOM_EXTENSIONS:
                win.total_ransom_renames += 1
                win.win_ransom_renames += 1

        elif ev.event_type == EVT_UNLINK:
            win.total_deletions += 1
            win.win_deletions += 1

        elif ev.event_type == EVT_CONNECT:
            win.total_connects += 1
            win.win_conns += 1
            if ev.dst_port in SUSPICIOUS_PORTS:
                win.total_susp_conns += 1
                win.win_susp_conns += 1

        elif ev.event_type == EVT_TRUNCATE:
            win.total_truncations += 1
            win.win_truncs += 1

        elif ev.event_type == EVT_CHMOD:
            win.total_chmods += 1
            win.win_chmods += 1

        elif ev.event_type == EVT_MMAP:
            win.total_mmap_writes += 1
            win.win_mmaps += 1

        elif ev.event_type == EVT_SENDFILE:
            win.total_sendfiles += 1
            win.win_sendfiles += 1

        elif ev.event_type == EVT_CLONE:
            win.total_clones += 1
            win.win_clones += 1

        elif ev.event_type == EVT_KILL:
            win.total_kills += 1
            win.win_kills += 1

    def _extract(self, win: _ProcessWindow) -> FeatureVector:
        win.prune()
        # Now O(1) — counters maintained incrementally in _update + prune
        return FeatureVector(
            pid                 = win.pid,
            comm                = win.comm,
            uid                 = win.uid,
            file_opens          = win.win_opens,
            unique_files        = len(win.unique_paths),
            write_bursts        = win.win_writes,
            total_bytes_written = win.bytes_written,
            renames             = win.win_renames,
            ransom_renames      = win.win_ransom_renames,
            deletions           = win.win_deletions,
            net_connections     = win.win_conns,
            suspicious_conns    = win.win_susp_conns,
            truncations         = win.win_truncs,
            chmods              = win.win_chmods,
            mmap_writes         = win.win_mmaps,
            sendfile_calls      = win.win_sendfiles,
            child_procs         = win.win_clones,
            kill_calls          = win.win_kills,
        )
