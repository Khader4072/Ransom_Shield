"""
shield_types.py
---------------
Module: Shared Type Definitions
Project: Ransom Shield

Python-side mirror of the C rs_event_t struct in rs_probes.c.
Uses ctypes so BCC can cast raw perf buffer bytes into Python objects.
"""

import ctypes
import socket

# ── Event type constants (mirrors enum in rs_probes.c) ───────────────────────

EVT_OPEN      = 1
EVT_WRITE     = 2
EVT_RENAME    = 3
EVT_UNLINK    = 4
EVT_CONNECT   = 5
EVT_TRUNCATE  = 6
EVT_CHMOD     = 7
EVT_MMAP      = 8
EVT_SENDFILE  = 9
EVT_CLONE     = 10
EVT_KILL      = 11

EVENT_NAMES = {
    EVT_OPEN:     "OPEN",
    EVT_WRITE:    "WRITE",
    EVT_RENAME:   "RENAME",
    EVT_UNLINK:   "UNLINK",
    EVT_CONNECT:  "CONNECT",
    EVT_TRUNCATE: "TRUNCATE",
    EVT_CHMOD:    "CHMOD",
    EVT_MMAP:     "MMAP",
    EVT_SENDFILE: "SENDFILE",
    EVT_CLONE:    "CLONE",
    EVT_KILL:     "KILL",
}

PATH_LEN = 256
COMM_LEN = 16

# ── Alert levels ──────────────────────────────────────────────────────────────

ALERT_NONE    = None
ALERT_INFO    = "INFO"
ALERT_WARNING = "WARNING"
ALERT_THREAT  = "THREAT"


# ── ctypes struct (field layout must exactly match C struct) ──────────────────

class RSEvent(ctypes.Structure):
    _fields_ = [
        ("pid",           ctypes.c_uint32),
        ("uid",           ctypes.c_uint32),
        ("ppid",          ctypes.c_uint32),
        ("event_type",    ctypes.c_uint32),
        ("comm",          ctypes.c_char * COMM_LEN),
        ("path_src",      ctypes.c_char * PATH_LEN),
        ("path_dst",      ctypes.c_char * PATH_LEN),
        ("bytes_written", ctypes.c_uint64),
        ("open_flags",    ctypes.c_int),
        ("dst_ip4",       ctypes.c_uint32),
        ("dst_port",      ctypes.c_uint16),
        ("ip_version",    ctypes.c_uint8),
        # new extended fields
        ("chmod_mode",    ctypes.c_uint32),
        ("mmap_len",      ctypes.c_uint64),
        ("target_pid",    ctypes.c_uint32),
        ("kill_sig",      ctypes.c_int),
        ("ts_ns",         ctypes.c_uint64),
    ]

    # ── Convenience properties ────────────────────────────────────────────────

    @property
    def comm_str(self) -> str:
        return self.comm.decode("utf-8", errors="replace").strip("\x00")

    @property
    def path_src_str(self) -> str:
        return self.path_src.decode("utf-8", errors="replace").strip("\x00")

    @property
    def path_dst_str(self) -> str:
        return self.path_dst.decode("utf-8", errors="replace").strip("\x00")

    @property
    def dst_ip_str(self) -> str:
        if self.ip_version == 4:
            try:
                return socket.inet_ntoa(self.dst_ip4.to_bytes(4, "little"))
            except Exception:
                return "?.?.?.?"
        return "(ipv6)"

    @property
    def type_name(self) -> str:
        return EVENT_NAMES.get(self.event_type, "UNKNOWN")
