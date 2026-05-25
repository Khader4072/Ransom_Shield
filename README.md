# Ransom Shield
## Intelligent Ransomware Detection through Real-Time Behavioral Analysis

**LBS College of Engineering — BTech in Information Technology**

| Member | Roll No |
|--------|---------|
| Abdul Khader A | KSD22IT001 |
| Devika H | KSD22IT011 |
| Hanna Fathima | KSD22IT016 |
| Khadeejath Jumana K A | KSD22IT021 |

**Project Guide:** Dr. Sulphikar A  
**Project Coordinator:** Dr. Anver S.R

---

## Problem Statement

Current security solutions fail against modern ransomware due to delayed detection and dependence on static signatures. There is a need for a real-time, low-overhead system for early detection using behavioral and intelligent techniques.

---

## Proposed Architecture

```
┌─────────────────────────────────────────────────────────────┐
│         User Space (Linux OS) — Applications / Processes    │
└──────────────────────┬──────────────────────────────────────┘
                       │  syscalls
┌──────────────────────▼──────────────────────────────────────┐
│     Kernel Space — eBPF Programs  (bpf/rs_probes.c)         │
│  File Open Monitor │ Write Monitor │ Rename Monitor         │
│  Unlink Monitor    │ Syscall Hooks (connect)                │
└──────────────────────┬──────────────────────────────────────┘
                       │  eBPF Maps & Perf Buffers
┌──────────────────────▼──────────────────────────────────────┐
│      Event Pipeline — Userspace Collector + Feature Extract  │
└────────┬─────────────────────────┬────────────────┬─────────┘
         │                         │                │
┌────────▼──────┐  ┌───────────────▼──────┐  ┌─────▼──────────┐
│  Signature    │  │  Behavioral Engine   │  │   ML Engine    │
│  Detection    │  │  (Signature-less)    │  │  XGBoost       │
│  Module 4     │  │  Module 3            │  │  Module 5      │
└────────┬──────┘  └───────────────┬──────┘  └─────┬──────────┘
         │                         │                │
┌────────▼─────────────────────────▼────────────────▼─────────┐
│              Decision Engine — Module 6                      │
│   Fuses all 3 layers → final verdict + confidence score      │
└──────────────────────┬──────────────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────────────┐
│         Alert & Response — Module 7                          │
│  Alert Generator │ JSONL Logger │ (Optional: Process Killer) │
└─────────────────────────────────────────────────────────────┘

             ┌────────────────────────────────────┐
             │  Sandbox & Training Environment     │
             │  Malware Simulator │ Dataset Builder│
             │  → ML Training (Module 5)           │
             └────────────────────────────────────┘
```

---

## Modules

| # | Module | File | Description |
|---|--------|------|-------------|
| 1 | eBPF Kernel Monitoring | `bpf/rs_probes.c` | Hooks openat, write, renameat2, unlinkat, connect |
| 2 | Userspace Event Collector | `modules/event_collector.py` | Aggregates events, extracts 17-feature behavioral vector per process |
| 3 | Behavioral Detection | `modules/behavioral_detector.py` | Signature-less, threshold-based; detects zero-day ransomware |
| 4 | Signature Detection | `modules/signature_detector.py` | Matches extensions, ransom notes, hashes, process names |
| 5 | ML Detection | `modules/ml_detector.py` | XGBoost classifier, precision-tuned threshold (0.969), trained on 13,000 real-world samples |
| 6 | Decision Engine | `modules/decision_engine.py` | Fuses all 3 layers, history-aware escalation |
| 7 | Alert & Response | `modules/alert_logger.py` | Coloured console + JSONL logs; optional process kill |
| 8 | Sandbox | `sandbox/simulator.py` | Safe 6-stage fake ransomware for testing + ML data generation |

---

## Technology Stack

- **eBPF** — Real-time kernel-level monitoring (no kernel modification)
- **BCC** (BPF Compiler Collection) — Loading and running eBPF programs
- **Python 3** — Userspace logic, feature extraction, alerting
- **XGBoost** — Gradient-boosted ML classifier (precision-tuned, threshold=0.969)
- **Linux Kernel Tracepoints** — Stable hooks for openat, write, rename, connect
- **Sandbox VM** — Safe isolated testing environment

---

## Requirements

```bash
# Ubuntu / Debian
sudo apt update
sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)

# ML dependencies
pip install xgboost scikit-learn numpy pandas --break-system-packages
```

---

## Usage

### Run the detector (requires root for eBPF)
```bash
sudo python3 ransom_shield.py                   # monitor all processes
sudo python3 ransom_shield.py --verbose         # print every event
sudo python3 ransom_shield.py --pid 1234        # monitor one PID
sudo python3 ransom_shield.py --kill            # kill on THREAT
```

### Test with the sandbox simulator (in a separate terminal)
```bash
python3 sandbox/simulator.py --files 50

# Behavior-only demo: encrypt in place without changing file extensions
python3 sandbox/simulator.py --files 80 --fast --no-rename

# Custom extension demo, useful after adding that extension to the signature set
python3 sandbox/simulator.py --files 50 --fast --ext .demo_locked
```

### Generate ML training data and train the model
```bash
python3 ransom_shield.py --generate-data        # creates data/training_dataset.csv + data/training_labels.csv
python3 ransom_shield.py --train                # trains XGBoost, saves ml/xgb_model.pkl + ml/xgb_meta.pkl
sudo python3 ransom_shield.py                   # now runs with trained XGBoost model
```

### Launch the GUI
```bash
python3 gui.py                                  # prompts for sudo password automatically
sudo python3 gui.py                             # no password prompt
```

### GonnaCry demo
```bash
python3 sandbox/simulator.py --files 40 --ext .gnncry --debug
```

### Analyze saved logs
```bash
python3 analyze_logs.py logs/*.jsonl
python3 analyze_logs.py logs/*.jsonl --min-conf 0.4 --show-reasons
```

---

## Detection Layers

### Layer 1 — Signature-Based (Module 4)
| Check | Examples |
|-------|---------|
| Ransomware extensions | `.locked` `.crypt` `.enc` `.wncry` `.cerber` (65+ extensions, 25 definite) |
| Ransom note filenames | `README_FOR_DECRYPT.txt` `HOW_TO_DECRYPT.html` |
| Malicious process names | `wannacry` `ryuk` `lockbit` `revil` `conti` `gonnacry` (36 names) |
| Known SHA-256 hashes | 1,009 hashes loaded from `data/known_hashes.txt` at startup |

### Layer 2 — Behavioral Detection (Module 3)
| Rule | Threshold | Weight |
|------|-----------|--------|
| High file open rate | ≥ 5 opens/sec | 0.15 |
| Mass unique file access | ≥ 30 files | 0.15 |
| Write burst | ≥ 3 × 512KB bursts | 0.20 |
| Mass renames | ≥ 10 renames | 0.15 |
| Ransomware extension rename | ≥ 1 | 0.25 |
| Mass deletions | ≥ 15 | 0.10 |
| High rename ratio | ≥ 0.5 | 0.10 |
| Suspicious port connection | ≥ 1 | 0.20 |

### Layer 3 — Machine Learning (Module 5)
- Algorithm: **XGBoost** gradient-boosted classifier
- Features: 17-dimensional behavioral feature vector (open rate, rename ratio, write bursts, entropy, etc.)
- Training: 13,000 real-world samples (CSU ransomware dataset) + synthetic data
- Threshold: 0.969 (persisted from training in `ml/xgb_meta.pkl` — precision-optimised)
- Accuracy: ~98% · Precision: 100% · outputs raw P(ransom) probability
- Fallback: Rule-based heuristic if no trained model exists

### Decision Fusion (Module 6)
| Condition | Alert Level |
|-----------|-------------|
| Signature fires (any match) | **THREAT** (immediate, Rule 1) |
| Single rename to definite extension (e.g. `.gnncry`, `.lockbit`) | **THREAT** (Rule 1 shortcut) |
| Signature + Behavioral + ML all agree | **THREAT** (conf=1.00, Rule 2) |
| Signature corroborated by Behavioral or ML | **THREAT** (Rule 3) |
| Behavioral + ML both flag | **THREAT** (Rule 4) |
| ML alone flags with P(ransom) ≥ 0.75 | **WARNING** (Rule 5) |
| Behavioral alone flags | **WARNING** (Rule 6, ML veto applies) |
| 3+ WARNINGs for same process in history | Escalated to **THREAT** |

---

## Project Structure

```
ransom_shield/
├── ransom_shield.py            ← main entry point
├── analyze_logs.py             ← offline log analyzer
├── README.md
├── bpf/
│   └── rs_probes.c             ← eBPF kernel probes (Module 1)
├── modules/
│   ├── shield_types.py         ← shared ctypes struct
│   ├── event_collector.py      ← userspace collector + feature extractor (Module 2)
│   ├── behavioral_detector.py  ← signature-less detection (Module 3)
│   ├── signature_detector.py   ← signature-based detection (Module 4)
│   ├── ml_detector.py          ← XGBoost ML detector (Module 5)
│   ├── decision_engine.py      ← fusion decision engine (Module 6)
│   └── alert_logger.py         ← alert & response (Module 7)
├── sandbox/
│   ├── simulator.py            ← fake ransomware simulator (Module 8)
│   └── generate_dataset.py     ← ML training data generator
├── ml/                         ← xgb_model.pkl, xgb_scaler.pkl, xgb_meta.pkl (auto-created)
├── data/                       ← training datasets + hash DB
└── logs/                       ← JSONL log output (auto-created)
```

---

## Identified Gaps Addressed

| Gap (from Literature Survey) | How Ransom Shield Addresses It |
|------------------------------|-------------------------------|
| Dependence on ransom note creation | Behavioral layer detects without notes |
| Limited handling of fileless ransomware | Kernel-level syscall tracing catches in-memory ops |
| Risk of false positives | Time-decay scoring + ML reduces false positives |
| Limited ML dataset | 13,000 real-world samples (CSU dataset) + synthetic simulator data |
| Threshold-based detection limitations | XGBoost ML with precision-tuned threshold supplements pure thresholds |
| Reactive nature of detection | Real-time kernel probes — sub-millisecond detection |
