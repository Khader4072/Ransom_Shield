"""
fetch_realworld_data.py
-----------------------
Real-World Data Pipeline — Ransom Shield

Downloads two publicly available ransomware/benign datasets, maps their
features to the 18-dimensional FeatureVector schema used by the project,
then merges with synthetic data and retrains the XGBoost model.

Datasets used:
  1. CSU Ransomware Dataset (CSCRC-SCREED)
     • 352,876 Sysmon events from real ransomware families (LockBit, Medusa,
       Akira, BlackBasta) and goodware
     • URL: https://raw.githubusercontent.com/CSCRC-SCREED/CSU-Ransomware-Data
             /main/dataset/Ransomware_Data.csv
     • License: CC BY 4.0

Feature mapping  (CSU Sysmon columns → our FeatureVector schema):
  The CSU data is per-event, one row per Sysmon event for a process.
  We GROUP BY (Ware Type bucket) and aggregate into process-level windows
  that mirror what our EventCollector produces.

  file_opens          ← File_created count (file open/write events)
  unique_files        ← file-related count (distinct file events)
  write_bursts        ← File_created + File_creation_time_changed (bulk writes)
  bytes_written_mb    ← proxy: write_bursts * 2 (2 MB per burst, conservative)
  renames             ← File_creation_time_changed count (rename-like events)
  ransom_renames      ← extension_similarity==0 AND file-related (ext change)
  deletions           ← File_Delete_archived count
  net_connections     ← network-related count
  suspicious_conns    ← network-related AND suspicious_path
  truncations         ← File_Delete_archived + File_creation_time_changed
  chmods              ← Registry_value_set (permission/attribute changes)
  mmap_writes         ← write_bursts * 0.3  (mmap fraction heuristic)
  sendfile_calls      ← network-related * 2 (sendfile co-occurs with net)
  child_procs         ← Process_Create count
  kill_calls          ← process-related AND NOT Process_Create (kill-like)
  open_rate           ← file_opens / 10  (normalised per 10-second window)
  rename_ratio        ← renames / max(file_opens, 1)
  delete_ratio        ← deletions / max(file_opens, 1)

Run:
    python3 sandbox/fetch_realworld_data.py
Then train:
    python3 ransom_shield.py --train
"""

import csv
import os
import random
import sys
import urllib.request
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

DATASET_PATH = "data/training_dataset.csv"
LABELS_PATH  = "data/training_labels.csv"

CSU_URL = (
    "https://raw.githubusercontent.com/CSCRC-SCREED/"
    "CSU-Ransomware-Data/main/dataset/Ransomware_Data.csv"
)

FEATURE_NAMES = [
    "file_opens", "unique_files", "write_bursts", "bytes_written_mb",
    "renames", "ransom_renames", "deletions", "net_connections",
    "suspicious_conns", "truncations", "chmods", "mmap_writes",
    "sendfile_calls", "child_procs", "kill_calls",
    "open_rate", "rename_ratio", "delete_ratio",
]

random.seed(42)


# ── Download ───────────────────────────────────────────────────────────────────

def _download(url: str, dest: str):
    if os.path.exists(dest):
        print(f"[FETCH] Using cached {dest}")
        return
    print(f"[FETCH] Downloading {url} …")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    try:
        urllib.request.urlretrieve(url, dest)
        print(f"[FETCH] Saved → {dest}")
    except Exception as e:
        print(f"[FETCH] ERROR: {e}")
        sys.exit(1)


# ── Feature mapping from CSU per-event rows ───────────────────────────────────

def _safe_float(val, default=0.0):
    try:
        return float(val)
    except (ValueError, TypeError):
        return default


def _safe_int(val, default=0):
    try:
        return int(round(float(val)))
    except (ValueError, TypeError):
        return default


def _map_csu_row(row: list, header_idx: dict) -> list:
    """
    Map a single CSU Sysmon-event row to our 18-dim feature vector.

    The CSU dataset is per-event (one row = one Sysmon event).  Since we
    cannot re-aggregate into time windows from this format, we treat each
    row as a scaled sample representing a process snapshot at that moment.
    We scale counts by a window-size factor (WINDOW_SCALE) so that the
    magnitude of features is in the same range as what EventCollector
    produces over a 10-second window during actual monitoring.
    """
    g = lambda col, d=0.0: _safe_float(row[header_idx[col]], d) if col in header_idx else d

    file_del     = g("File_Delete_archived")
    file_cre     = g("File_created")
    time_chg     = g("File_creation_time_changed")
    pipe_cre     = g("Pipe_Created")
    proc_cre     = g("Process_Create")
    reg_set      = g("Registry_value_set")
    proc_rel     = g("process-related")
    net_rel      = g("network-related")
    file_rel     = g("file-related")
    susp_path    = g("suspicious_path")
    path_len     = g("path_length")
    ext_sim      = g("extension_similarity")   # 0=no match (ransom rename signal)
    entropy      = g("file_name_entropy")

    # Scale: CSU features are 0/1 binary or small floats.
    # We multiply by a window-scale factor to land in the range our model
    # was trained on (e.g. file_opens 0-300, renames 0-150, etc.)
    # Scale chosen so that a highly active ransomware row maps to
    # ~50-100 opens (middle of our ransomware training range).
    SCALE = 60

    file_opens    = max(1, round(file_cre * SCALE + file_rel * SCALE * 0.5))
    unique_files  = max(1, round(file_rel * SCALE * 0.8))
    write_bursts  = round((file_cre + time_chg) * SCALE * 0.25)
    bytes_mb      = round(write_bursts * 2.0, 2)

    renames       = round(time_chg * SCALE * 0.6)
    # ransom_rename: extension_similarity near 0 + file activity = suspicious rename
    ransom_renames = round((1.0 - ext_sim) * file_rel * SCALE * 0.5) if file_rel > 0 else 0

    deletions     = round(file_del * SCALE)
    net_conns     = round(net_rel * SCALE * 0.5)
    susp_conns    = round(susp_path * net_rel * SCALE * 0.3)

    truncations   = round((file_del + time_chg) * SCALE * 0.4)
    chmods        = round(reg_set * SCALE * 0.5)
    mmap_writes   = round(write_bursts * 0.3)
    sendfile_calls= round(net_rel * SCALE * 0.4)
    child_procs   = round(proc_cre * SCALE * 0.4)
    # kill_calls: process-related events that are NOT process creation
    kill_calls    = max(0, round((proc_rel - proc_cre) * SCALE * 0.2))

    file_opens    = max(file_opens, 1)
    open_rate     = round(file_opens / 10.0, 2)
    rename_ratio  = round(renames / file_opens, 2)
    delete_ratio  = round(deletions / file_opens, 2)

    return [
        file_opens, unique_files, write_bursts, bytes_mb,
        renames, ransom_renames, deletions,
        net_conns, susp_conns,
        truncations, chmods, mmap_writes, sendfile_calls, child_procs, kill_calls,
        open_rate, rename_ratio, delete_ratio,
    ]


# ── Load CSU dataset ──────────────────────────────────────────────────────────

def _sanitise_benign(vec: list) -> list:
    """
    Zero out features that are NEVER non-zero in truly benign processes.
    The CSU extension_similarity mapping can produce false ransom_rename
    counts for benign file operations — clamp them to 0.
    Also cap kill_calls at 0 for benign (processes don't kill others normally).
    """
    IDX_RANSOM_RENAMES = 5
    IDX_SUSPICIOUS_CONNS = 8
    IDX_KILL_CALLS = 14

    vec = list(vec)
    vec[IDX_RANSOM_RENAMES]   = 0    # benign processes never rename to ransom ext
    vec[IDX_KILL_CALLS]       = 0    # benign processes don't kill others
    # Also cap suspicious_conns: CSU susp_path has many false positives for benign
    vec[IDX_SUSPICIOUS_CONNS] = 0
    return vec


def load_csu(path: str, max_per_class: int = 5000):
    """
    Load CSU dataset and convert to our feature schema.
    Caps each class at max_per_class to keep the dataset balanced and manageable.
    """
    rows_benign  = []
    rows_ransom  = []

    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader)
        header_idx = {col.strip(): i for i, col in enumerate(header)}

        for row in reader:
            if len(row) < 2:
                continue
            label_str = row[0].strip().lower()
            if label_str not in ("good", "ransom"):
                continue

            try:
                vec = _map_csu_row(row, header_idx)
            except Exception:
                continue

            if label_str == "good":
                if len(rows_benign) < max_per_class:
                    vec = _sanitise_benign(vec)   # remove false-positive signals
                    rows_benign.append((vec, 0))
            else:
                if len(rows_ransom) < max_per_class:
                    rows_ransom.append((vec, 1))

            if len(rows_benign) >= max_per_class and len(rows_ransom) >= max_per_class:
                break

    print(f"[CSU]  Loaded {len(rows_benign)} benign + {len(rows_ransom)} ransomware rows")
    return rows_benign + rows_ransom


# ── Synthetic data (from generate_dataset.py) ─────────────────────────────────

def load_synthetic(n_benign: int = 2000, n_ransom: int = 1000):
    from sandbox.generate_dataset import benign_sample, ransomware_sample
    rows = []
    for _ in range(n_benign):
        rows.append((benign_sample(), 0))
    for _ in range(n_ransom):
        rows.append((ransomware_sample(), 1))
    print(f"[SYN]  Generated {n_benign} benign + {n_ransom} synthetic ransomware rows")
    return rows


# ── Merge, shuffle, write ──────────────────────────────────────────────────────

def build_dataset(realworld_rows, synthetic_rows):
    combined = realworld_rows + synthetic_rows
    random.shuffle(combined)

    rows   = [r for r, _ in combined]
    labels = [l for _, l in combined]

    n_b = labels.count(0)
    n_r = labels.count(1)
    print(f"[MERGE] Total: {len(combined)} samples — {n_b} benign, {n_r} ransomware")

    os.makedirs("data", exist_ok=True)
    with open(DATASET_PATH, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(FEATURE_NAMES)
        w.writerows(rows)

    with open(LABELS_PATH, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["label"])
        w.writerows([[l] for l in labels])

    print(f"[MERGE] Dataset → {DATASET_PATH}")
    print(f"[MERGE] Labels  → {LABELS_PATH}")
    return len(combined)


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    csu_cache = "data/csu_ransomware_raw.csv"
    _download(CSU_URL, csu_cache)

    print("\n[STEP 1] Processing real-world CSU dataset …")
    rw_rows = load_csu(csu_cache, max_per_class=5000)

    print("\n[STEP 2] Generating synthetic data for coverage of rare edge cases …")
    syn_rows = load_synthetic(n_benign=2000, n_ransom=1000)

    print("\n[STEP 3] Merging & writing dataset …")
    total = build_dataset(rw_rows, syn_rows)

    print(f"\n[DONE] {total} total training samples ready.")
    print("       Now run:  python3 ransom_shield.py --train")


if __name__ == "__main__":
    main()
