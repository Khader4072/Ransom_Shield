"""
analyze_logs.py
---------------
Offline Log Analysis Tool

Project: Ransom Shield

Parses JSONL log files and generates a threat analysis report.

Usage:
    python3 analyze_logs.py logs/ransom_shield_*.jsonl
    python3 analyze_logs.py logs/ransom_shield_*.jsonl --min-conf 0.5
    python3 analyze_logs.py logs/ransom_shield_*.jsonl --show-reasons
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path


def parse_args():
    p = argparse.ArgumentParser(description="Ransom Shield — Log Analyzer")
    p.add_argument("logs",         nargs="+",     help="JSONL log file(s)")
    p.add_argument("--min-conf",   type=float,    default=0.3,  help="Min confidence threshold")
    p.add_argument("--show-reasons", action="store_true",       help="Show detection reasons")
    return p.parse_args()


def load(paths):
    records = []
    for path in paths:
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try: records.append(json.loads(line))
                        except json.JSONDecodeError: pass
        except FileNotFoundError:
            print(f"[WARN] Not found: {path}")
    return records


def report(records, min_conf: float, show_reasons: bool):
    by_pid = defaultdict(list)
    for r in records:
        if "pid" in r:
            by_pid[r["pid"]].append(r)

    flagged = []
    for pid, evts in by_pid.items():
        peak = max((e.get("confidence", 0) for e in evts), default=0)
        threats  = [e for e in evts if e.get("level") == "THREAT"]
        warnings = [e for e in evts if e.get("level") == "WARNING"]
        if peak >= min_conf or threats or warnings:
            comm = evts[0].get("comm", "?")
            flagged.append({"pid": pid, "comm": comm, "peak_conf": peak,
                            "threats": len(threats), "warnings": len(warnings),
                            "evts": evts})

    flagged.sort(key=lambda x: -x["peak_conf"])

    print("\n" + "═"*60)
    print("  Ransom Shield — Threat Analysis Report")
    print("  LBS College of Engineering · BTech IT")
    print("═"*60)

    if not flagged:
        print(f"\n  No processes exceeded confidence {min_conf}\n")
        return

    for p in flagged:
        icon = "🔴" if p["threats"] else "🟡"
        print(f"\n  {icon}  PID={p['pid']}  comm={p['comm']}")
        print(f"     Peak confidence : {p['peak_conf']:.3f}")
        print(f"     Alerts          : {p['threats']} THREAT / {p['warnings']} WARNING")
        if show_reasons:
            all_reasons = []
            for e in p["evts"]:
                all_reasons.extend(e.get("reasons", []))
            unique = sorted(set(all_reasons))
            for r in unique:
                print(f"     → {r}")

    print(f"\n  Flagged processes: {len(flagged)}")
    print("═"*60 + "\n")


def main():
    args = parse_args()
    records = load(args.logs)
    if not records:
        sys.exit("[ERROR] No records found.")
    report(records, args.min_conf, args.show_reasons)


if __name__ == "__main__":
    main()
