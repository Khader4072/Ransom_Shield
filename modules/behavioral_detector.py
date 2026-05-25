"""
behavioral_detector.py
----------------------
Module 3: Behavioral (Signature-less) Detection

Project: Ransom Shield

Detects ransomware based on ABNORMAL FILE BEHAVIOR — no signatures needed.
This catches zero-day and unknown ransomware families.

Detection criteria (all threshold-based):
  - High file open rate           → rapid file enumeration
  - Large unique file count       → mass file access
  - Write bursts                  → bulk data modification
  - High rename count             → mass extension changes
  - High delete count             → original file removal
  - Suspicious network activity   → C2 communication

Returns a BehavioralResult with:
  - triggered: list of rules that fired
  - confidence: 0.0–1.0 score
  - verdict: CLEAN / SUSPICIOUS / MALICIOUS
"""

from dataclasses import dataclass, field
from typing import List

from modules.event_collector import FeatureVector

# ── Tunable thresholds ────────────────────────────────────────────────────────

THRESHOLDS = {
    "open_rate":        8.0,   # opens/sec — raised to avoid browser FP
    "unique_files":     50,    # distinct files — raised to avoid browser cache FP
    "write_bursts":     5,     # 512 KB burst events — raised to avoid download FP
    "renames":          15,    # rename ops per window — raised to avoid build FP
    "ransom_renames":   1,     # any rename to known ransomware extension
    "deletions":        20,    # unlink ops — raised to avoid cache-cleanup FP
    "rename_ratio":     0.6,   # renames / opens — raised to avoid temp-file FP
    "suspicious_conns": 1,     # connections to suspicious ports
    "truncations":      8,     # ftruncate/truncate — raised to avoid log-rotate FP
    "chmods":           8,     # permission-reducing chmod — raised for installer FP
    "mmap_writes":      30,    # writable mmap — high because browsers use mmap heavily
    "sendfile_calls":   10,    # sendfile bulk copy — raised for web-server FP
    "child_procs":      10,    # clone/fork calls — raised for parallel build FP
    "kill_calls":       1,     # any kill() targeting another process
}

# ── Proportional cap per rule: value is clamped to this multiple of threshold ─
# e.g. cap=3.0 means a value 3× threshold gives full weight; beyond that, same.
_CAP = {
    "open_rate": 2.0, "unique_files": 2.0, "write_bursts": 2.0,
    "renames": 3.0, "ransom_renames": 5.0, "deletions": 2.0,
    "rename_ratio": 1.5, "suspicious_conns": 2.0, "truncations": 3.0,
    "chmods": 2.0, "mmap_writes": 2.0, "sendfile_calls": 2.0,
    "child_procs": 2.0, "kill_calls": 3.0,
}

# Each rule: (name, feature_key, feature_getter, max_weight, description)
# weight is now the MAXIMUM contribution; actual = weight * proportional_ratio
RULES = [
    ("HIGH_OPEN_RATE",    "open_rate",        lambda f: f.open_rate,       0.12, "Rapid file enumeration"),
    ("MASS_FILE_ACCESS",  "unique_files",     lambda f: f.unique_files,    0.12, "Mass unique file access"),
    ("WRITE_BURST",       "write_bursts",     lambda f: f.write_bursts,    0.18, "Bulk write activity"),
    ("MASS_RENAME",       "renames",          lambda f: f.renames,         0.14, "Mass file renames"),
    ("RANSOM_RENAME",     "ransom_renames",   lambda f: f.ransom_renames,  0.35, "Rename to ransomware extension"),
    ("MASS_DELETE",       "deletions",        lambda f: f.deletions,       0.10, "Mass file deletions"),
    ("HIGH_RENAME_RATIO", "rename_ratio",     lambda f: f.rename_ratio,    0.10, "High rename-to-open ratio"),
    ("SUSPICIOUS_CONN",   "suspicious_conns", lambda f: f.suspicious_conns,0.20, "C2 network connection"),
    ("MASS_TRUNCATE",     "truncations",      lambda f: f.truncations,     0.20, "Mass file truncation before rewrite"),
    ("MASS_CHMOD",        "chmods",           lambda f: f.chmods,          0.12, "Mass permission removal on files"),
    ("MMAP_WRITE_BURST",  "mmap_writes",      lambda f: f.mmap_writes,     0.16, "Writable mmap — write() bypass technique"),
    ("SENDFILE_BURST",    "sendfile_calls",   lambda f: f.sendfile_calls,  0.12, "Bulk sendfile — write() bypass technique"),
    ("WORKER_SPAWN",      "child_procs",      lambda f: f.child_procs,     0.12, "Spawning parallel encryption workers"),
    ("KILLING_PROCESSES", "kill_calls",       lambda f: f.kill_calls,      0.22, "Killing other processes (backup/AV termination)"),
]

VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_MALICIOUS  = "MALICIOUS"
VERDICT_CLEAN      = "CLEAN"


@dataclass
class BehavioralResult:
    pid:        int
    comm:       str
    triggered:  List[str]  = field(default_factory=list)
    details:    List[str]  = field(default_factory=list)
    confidence: float      = 0.0
    verdict:    str        = VERDICT_CLEAN

    @property
    def is_flagged(self) -> bool:
        return self.verdict != VERDICT_CLEAN


class BehavioralDetector:
    """
    Applies threshold-based behavioral rules to a FeatureVector.
    No trained model — works on day-zero ransomware.

    Scoring is proportional: a feature 2× above its threshold contributes
    more weight than one just barely crossing it. This reduces the chance
    of a single marginal signal driving the verdict.
    """

    def analyze(self, features: FeatureVector) -> BehavioralResult:
        result = BehavioralResult(pid=features.pid, comm=features.comm)
        total_weight = 0.0

        for name, key, getter, max_weight, desc in RULES:
            value     = getter(features)
            threshold = THRESHOLDS[key]
            if value >= threshold:
                cap   = _CAP.get(key, 2.0)
                ratio = min((value - threshold) / (threshold * (cap - 1.0) + 1e-9) + 1.0, cap) / cap
                contribution = max_weight * ratio
                result.triggered.append(name)
                result.details.append(
                    f"{desc}: {value:.1f} (thr={threshold}, contrib={contribution:.3f})"
                )
                total_weight += contribution

        # ── Combo rule: truncation + write_burst together = in-place encryption ─
        # BlackCat/Conti style — truncate file then rewrite with encrypted data.
        # Neither signal alone is conclusive; together they are very strong.
        if (features.truncations >= THRESHOLDS["truncations"]
                and features.write_bursts >= THRESHOLDS["write_bursts"]
                and "MASS_TRUNCATE" not in result.triggered):
            result.triggered.append("COMBO_ENCRYPT")
            result.details.append(
                f"In-place encryption pattern: "
                f"truncations={features.truncations} + write_bursts={features.write_bursts}"
            )
            total_weight += 0.25

        result.confidence = min(total_weight, 1.0)

        if result.confidence >= 0.40:
            result.verdict = VERDICT_MALICIOUS
        elif result.confidence >= 0.20:
            result.verdict = VERDICT_SUSPICIOUS

        return result
