"""
generate_dataset.py
-------------------
Training Data Generator — Sandbox Environment

Project: Ransom Shield

Generates a labeled CSV dataset of behavioral feature vectors suitable for
training the XGBoost classifier.

Real-world-inspired profiles (sources: EMBER dataset patterns, CIC-IDS2018,
CTU-13 botnet traces, malware sandbox reports for WannaCry / LockBit /
BlackCat / Conti families):

Benign profiles (label=0):
  idle        — near-zero activity process (sleep, daemon polling)
  text_editor — light write, no renames, very few deletes
  browser     — heavy mmap, lots of unique file reads, moderate net conns
  build       — high opens, clones, moderate renames (temp → final)
  package_mgr — very high opens/deletes/chmods (dpkg/apt)
  archive     — high write bursts, sendfile, few renames
  media_enc   — high write bursts + mmaps, clones, no renames
  git_ops     — moderate opens, renames (rename atomic write), few deletes
  backup_tool — high opens, high write bursts, sendfile, many unique files
  log_rotate  — truncations + moderate renames, low count

Ransomware profiles (label=1):
  extension_rename — classic WannaCry/LockBit style: mass renames to ransom ext
  in_place_encrypt — BlackCat/Conti: truncate + rewrite, no rename
  hybrid           — renames + truncations + kills (mixed tactic)
  slow_and_low     — stealthy: low counts but clear ransom extension rename
  network_c2       — connects to suspicious port + bulk write + kill

Output: data/training_dataset.csv
        data/training_labels.csv

Run with:
    python3 sandbox/generate_dataset.py
Then train:
    python3 ransom_shield.py --train
"""

import csv
import os
import random

random.seed(42)

DATASET_PATH = "data/training_dataset.csv"
LABELS_PATH  = "data/training_labels.csv"

FEATURE_NAMES = [
    "file_opens", "unique_files", "write_bursts", "bytes_written_mb",
    "renames", "ransom_renames", "deletions", "net_connections",
    "suspicious_conns", "truncations", "chmods", "mmap_writes",
    "sendfile_calls", "child_procs", "kill_calls",
    "open_rate", "rename_ratio", "delete_ratio",
]


# ── Helpers ────────────────────────────────────────────────────────────────────

def _r(lo, hi):
    return random.randint(lo, hi)

def _f(lo, hi):
    return round(random.uniform(lo, hi), 2)

def _build_row(opens, unique, bursts, bytes_mb, renames, ransom_r,
               deletes, net_conns, susp_conns, truncs, chmods, mmaps,
               sendfile, clones, kills):
    opens = max(opens, 1)
    return [
        opens, unique, bursts, bytes_mb,
        renames, ransom_r, deletes,
        net_conns, susp_conns,
        truncs, chmods, mmaps, sendfile, clones, kills,
        round(opens / 10.0, 2),
        round(renames / opens, 2),
        round(deletes / opens, 2),
    ]


# ── Benign profiles ────────────────────────────────────────────────────────────

def _benign_idle():
    opens = _r(0, 5)
    return _build_row(
        opens=opens, unique=_r(0, 4), bursts=0, bytes_mb=_f(0, 0.5),
        renames=0, ransom_r=0, deletes=_r(0, 1),
        net_conns=_r(0, 3), susp_conns=0,
        truncs=0, chmods=0, mmaps=_r(0, 2), sendfile=0, clones=0, kills=0,
    )

def _benign_text_editor():
    opens = _r(2, 20)
    renames = _r(0, 3)   # atomic write via rename
    return _build_row(
        opens=opens, unique=_r(1, opens), bursts=_r(0, 1), bytes_mb=_f(0, 5),
        renames=renames, ransom_r=0, deletes=_r(0, 2),
        net_conns=_r(0, 2), susp_conns=0,
        truncs=_r(0, 2), chmods=0, mmaps=_r(0, 3), sendfile=0, clones=0, kills=0,
    )

def _benign_browser():
    opens = _r(50, 300)
    return _build_row(
        opens=opens, unique=_r(30, opens), bursts=_r(0, 4), bytes_mb=_f(1, 80),
        renames=_r(0, 10), ransom_r=0, deletes=_r(0, 15),
        net_conns=_r(5, 40), susp_conns=0,
        truncs=_r(0, 5), chmods=0, mmaps=_r(10, 80), sendfile=_r(0, 5),
        clones=_r(0, 20), kills=0,
    )

def _benign_build():
    opens = _r(40, 350)
    renames = _r(0, 20)   # temp-file rename pattern in build systems
    return _build_row(
        opens=opens, unique=_r(20, opens), bursts=_r(0, 8), bytes_mb=_f(1, 300),
        renames=renames, ransom_r=0, deletes=_r(0, 20),
        net_conns=_r(0, 5), susp_conns=0,
        truncs=_r(0, 10), chmods=_r(0, 8), mmaps=_r(0, 50), sendfile=_r(0, 10),
        clones=_r(1, 30), kills=0,
    )

def _benign_package_mgr():
    opens = _r(100, 600)
    return _build_row(
        opens=opens, unique=_r(60, opens), bursts=_r(0, 20), bytes_mb=_f(20, 1500),
        renames=_r(0, 30), ransom_r=0, deletes=_r(0, 60),
        net_conns=_r(2, 15), susp_conns=0,
        truncs=_r(0, 15), chmods=_r(5, 40), mmaps=_r(0, 30), sendfile=_r(0, 15),
        clones=_r(0, 25), kills=0,
    )

def _benign_archive():
    opens = _r(5, 80)
    return _build_row(
        opens=opens, unique=_r(5, opens), bursts=_r(2, 35), bytes_mb=_f(50, 3000),
        renames=_r(0, 5), ransom_r=0, deletes=_r(0, 10),
        net_conns=_r(0, 3), susp_conns=0,
        truncs=_r(0, 3), chmods=_r(0, 3), mmaps=_r(0, 10), sendfile=_r(0, 25),
        clones=_r(0, 10), kills=0,
    )

def _benign_media_encoder():
    opens = _r(3, 30)
    return _build_row(
        opens=opens, unique=_r(2, opens), bursts=_r(5, 40), bytes_mb=_f(200, 5000),
        renames=_r(0, 3), ransom_r=0, deletes=_r(0, 3),
        net_conns=_r(0, 2), susp_conns=0,
        truncs=_r(0, 2), chmods=0, mmaps=_r(20, 60), sendfile=_r(0, 5),
        clones=_r(0, 8), kills=0,
    )

def _benign_git():
    opens = _r(10, 120)
    renames = _r(0, 15)   # git uses rename for atomic index writes
    return _build_row(
        opens=opens, unique=_r(5, opens), bursts=_r(0, 3), bytes_mb=_f(0.1, 50),
        renames=renames, ransom_r=0, deletes=_r(0, 20),
        net_conns=_r(0, 5), susp_conns=0,
        truncs=_r(0, 4), chmods=_r(0, 5), mmaps=_r(0, 15), sendfile=_r(0, 3),
        clones=_r(0, 10), kills=0,
    )

def _benign_backup():
    opens = _r(50, 400)
    return _build_row(
        opens=opens, unique=_r(40, opens), bursts=_r(5, 50), bytes_mb=_f(100, 8000),
        renames=_r(0, 10), ransom_r=0, deletes=_r(0, 15),
        net_conns=_r(0, 10), susp_conns=0,
        truncs=_r(0, 5), chmods=_r(0, 5), mmaps=_r(0, 20), sendfile=_r(10, 60),
        clones=_r(0, 15), kills=0,
    )

def _benign_log_rotate():
    opens = _r(5, 30)
    return _build_row(
        opens=opens, unique=_r(3, opens), bursts=_r(0, 2), bytes_mb=_f(0.5, 20),
        renames=_r(2, 10), ransom_r=0, deletes=_r(0, 5),
        net_conns=0, susp_conns=0,
        truncs=_r(3, 12), chmods=_r(0, 3), mmaps=0, sendfile=0,
        clones=0, kills=0,
    )

_BENIGN_PROFILES = [
    _benign_idle, _benign_text_editor, _benign_browser, _benign_build,
    _benign_package_mgr, _benign_archive, _benign_media_encoder,
    _benign_git, _benign_backup, _benign_log_rotate,
]

# Weights: browser + build + package_mgr are most common on a desktop
_BENIGN_WEIGHTS = [3, 5, 10, 10, 8, 6, 5, 7, 4, 4]


def benign_sample() -> list:
    fn = random.choices(_BENIGN_PROFILES, weights=_BENIGN_WEIGHTS, k=1)[0]
    return fn()


# ── Ransomware profiles ────────────────────────────────────────────────────────

def _ransom_extension_rename():
    """WannaCry / LockBit style — renames every file to a ransom extension."""
    opens    = _r(30, 200)
    renames  = _r(opens // 2, opens)   # rename most opened files
    ransom_r = renames                  # all renames go to ransom ext
    deletes  = _r(opens // 3, opens)
    truncs   = _r(5, opens // 2)
    chmods   = _r(0, opens // 3)
    return _build_row(
        opens=opens, unique=_r(opens // 2, opens),
        bursts=_r(3, 12), bytes_mb=_f(5, 80),
        renames=renames, ransom_r=ransom_r, deletes=deletes,
        net_conns=_r(0, 3), susp_conns=_r(0, 1),
        truncs=truncs, chmods=chmods, mmaps=_r(0, 15),
        sendfile=_r(0, 6), clones=_r(1, 10), kills=_r(0, 3),
    )

def _ransom_in_place():
    """BlackCat / Conti style — truncate + overwrite in-place, no rename."""
    opens = _r(20, 150)
    truncs = _r(opens // 2, opens)   # truncate before rewrite
    return _build_row(
        opens=opens, unique=_r(opens // 2, opens),
        bursts=_r(5, 20), bytes_mb=_f(10, 200),
        renames=_r(0, 5), ransom_r=0, deletes=_r(opens // 4, opens),
        net_conns=_r(0, 3), susp_conns=_r(0, 1),
        truncs=truncs, chmods=_r(opens // 4, opens // 2),
        mmaps=_r(5, 30), sendfile=_r(0, 5), clones=_r(2, 12), kills=_r(0, 4),
    )

def _ransom_hybrid():
    """Mixed: some renames to ransom ext + in-place truncations + kills."""
    opens    = _r(25, 120)
    renames  = _r(opens // 3, opens)
    ransom_r = _r(renames // 2, renames)
    truncs   = _r(opens // 3, opens)
    return _build_row(
        opens=opens, unique=_r(opens // 2, opens),
        bursts=_r(4, 15), bytes_mb=_f(8, 120),
        renames=renames, ransom_r=ransom_r, deletes=_r(opens // 3, opens),
        net_conns=_r(0, 3), susp_conns=_r(0, 2),
        truncs=truncs, chmods=_r(3, opens // 2),
        mmaps=_r(3, 25), sendfile=_r(0, 8), clones=_r(1, 15), kills=_r(1, 6),
    )

def _ransom_slow_low():
    """Stealthy — low rates but renaming to clear ransom extensions."""
    opens    = _r(5, 30)
    renames  = _r(3, opens)
    ransom_r = renames
    return _build_row(
        opens=opens, unique=_r(3, opens),
        bursts=_r(1, 4), bytes_mb=_f(0.5, 10),
        renames=renames, ransom_r=ransom_r, deletes=_r(2, opens),
        net_conns=_r(0, 2), susp_conns=0,
        truncs=_r(2, opens), chmods=_r(0, 5),
        mmaps=_r(0, 5), sendfile=0, clones=_r(0, 3), kills=_r(0, 2),
    )

def _ransom_network_c2():
    """C2 beaconing ransomware — bulk write + suspicious port connection."""
    opens = _r(20, 100)
    return _build_row(
        opens=opens, unique=_r(opens // 2, opens),
        bursts=_r(3, 10), bytes_mb=_f(5, 60),
        renames=_r(0, opens // 4), ransom_r=_r(0, 3), deletes=_r(opens // 4, opens),
        net_conns=_r(2, 10), susp_conns=_r(1, 4),
        truncs=_r(3, opens // 2), chmods=_r(2, 10),
        mmaps=_r(0, 15), sendfile=_r(0, 5), clones=_r(1, 8), kills=_r(1, 4),
    )

_RANSOM_PROFILES = [
    _ransom_extension_rename, _ransom_in_place, _ransom_hybrid,
    _ransom_slow_low, _ransom_network_c2,
]

# Weights: extension-rename and in-place are most observed in the wild
_RANSOM_WEIGHTS = [35, 30, 15, 10, 10]


def ransomware_sample() -> list:
    fn = random.choices(_RANSOM_PROFILES, weights=_RANSOM_WEIGHTS, k=1)[0]
    return fn()


# ── Generator ──────────────────────────────────────────────────────────────────

def generate(n_benign: int = 2000, n_ransom: int = 1000):
    """
    Generate training data.  Default 2000 benign : 1000 ransom (2:1 ratio).
    XGBoost scale_pos_weight=2.0 will handle the imbalance correctly.
    A larger, more varied benign set is the single biggest driver of low FP.
    """
    os.makedirs("data", exist_ok=True)

    rows   = []
    labels = []

    for _ in range(n_benign):
        rows.append(benign_sample())
        labels.append(0)

    for _ in range(n_ransom):
        rows.append(ransomware_sample())
        labels.append(1)

    # Shuffle
    combined = list(zip(rows, labels))
    random.shuffle(combined)
    rows, labels = zip(*combined)

    with open(DATASET_PATH, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(FEATURE_NAMES)
        w.writerows(rows)

    with open(LABELS_PATH, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["label"])
        w.writerows([[lbl] for lbl in labels])

    print(f"[GEN] Dataset saved → {DATASET_PATH}  "
          f"({n_benign} benign + {n_ransom} ransomware = {n_benign+n_ransom} total)")


if __name__ == "__main__":
    generate()
    print("[GEN] Now run:  python3 ransom_shield.py --train")
