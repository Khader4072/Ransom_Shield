"""
simulator.py
------------
Module 8: Sandbox Testing Environment — Fake Ransomware Simulator

Project: Ransom Shield

Simulates ransomware behavior in a safe temp directory.
All operations are confined — no real user files are touched.

Stages:
  1. Create victim files
  2. Open + truncate + rewrite each file (encryption pattern)
  3. Rename every file to .locked extension  ← key detection trigger
  4. chmod 000 on renamed files
  5. Delete shadow/backup copies
  6. Drop ransom note
  7. C2 beacon attempt

Usage:
    python3 sandbox/simulator.py              # default 30 files
    python3 sandbox/simulator.py --files 50   # more files = stronger signal
    python3 sandbox/simulator.py --fast       # no delays, triggers faster
    python3 sandbox/simulator.py --debug      # print every operation
"""

import argparse
import os
import random
import socket
import string
import tempfile
import time

RANSOM_EXT = ".locked"
NOTE_NAME  = "README_FOR_DECRYPT.txt"
NOTE_TEXT  = (
    "YOUR FILES HAVE BEEN ENCRYPTED.\n"
    "This is a SIMULATION by Ransom Shield for testing.\n"
    "No real files were harmed.\n"
)

def random_content(size: int = 4096) -> bytes:
    return bytes(random.getrandbits(8) for _ in range(size))

def random_filename(ext: str = ".txt") -> str:
    name = "".join(random.choices(string.ascii_lowercase, k=8))
    return name + ext

def run_simulation(base_dir: str, n_files: int = 30,
                   delay: float = 0.02, debug: bool = False,
                   ransom_ext: str = RANSOM_EXT,
                   rename_files: bool = True):

    def log(msg):
        if debug:
            print(f"  [DBG] {msg}")

    print(f"\n{'='*55}")
    print(f"  Ransom Shield — Ransomware Simulator")
    print(f"  Sandbox: {base_dir}")
    mode = "rename" if rename_files else "in-place"
    print(f"  Files:   {n_files}  |  Delay: {delay}s  |  Mode: {mode}")
    print(f"{'='*55}")

    # ── Stage 1: Create victim files ─────────────────────────────────────────
    print("\n[Stage 1] Creating victim files...")
    extensions = [".txt", ".pdf", ".docx", ".jpg", ".xlsx", ".png", ".csv"]
    victims = []
    for i in range(n_files):
        ext  = random.choice(extensions)
        path = os.path.join(base_dir, random_filename(ext))
        size = random.randint(8192, 131072)   # 8KB–128KB
        with open(path, "wb") as f:
            f.write(random_content(size))
        victims.append(path)
        log(f"created {os.path.basename(path)}")
    print(f"  ✓ Created {len(victims)} files")

    # ── Stage 2: Truncate + rewrite (encryption pattern) ────────────────────
    print("\n[Stage 2] Truncating and rewriting files (encryption)...")
    for path in victims:
        try:
            # ftruncate to zero first — strong ransomware signal
            with open(path, "r+b") as f:
                f.truncate(0)
            # write "encrypted" content
            with open(path, "wb") as f:
                f.write(random_content(random.randint(8192, 131072)))
            log(f"truncated+rewrote {os.path.basename(path)}")
            time.sleep(delay)
        except OSError as e:
            log(f"error: {e}")
    print(f"  ✓ Truncated and rewrote {len(victims)} files")

    # ── Stage 3: Optional extension rename ───────────────────────────────────
    renamed = []
    if rename_files:
        print(f"\n[Stage 3] Renaming files to {ransom_ext} (signature trigger)...")
        for path in victims:
            new_path = path + ransom_ext
            try:
                os.rename(path, new_path)
                renamed.append(new_path)
                log(f"renamed -> {os.path.basename(new_path)}")
                time.sleep(delay)
            except OSError as e:
                log(f"rename error: {e}")
        print(f"  ✓ Renamed {len(renamed)} files to {ransom_ext}")
    else:
        print("\n[Stage 3] Keeping original filenames (behavior-only test)...")
        renamed = list(victims)
        print("  ✓ No ransomware extension used")

    # ── Stage 4: chmod 000 (lock victims out) ────────────────────────────────
    print("\n[Stage 4] Removing file permissions (chmod 000)...")
    for path in renamed:
        try:
            os.chmod(path, 0o000)
            log(f"chmod 000 {os.path.basename(path)}")
            time.sleep(delay / 2)
        except OSError:
            pass
    print(f"  ✓ Removed permissions on {len(renamed)} files")

    # ── Stage 5: Delete shadow/backup files ──────────────────────────────────
    print("\n[Stage 5] Deleting backup/shadow copies...")
    deleted = 0
    for path in renamed[:max(n_files // 2, 8)]:
        try:
            shadow = path + ".bak"
            with open(shadow, "wb") as f:
                f.write(b"backup")
            os.unlink(shadow)
            deleted += 1
            log(f"deleted {os.path.basename(shadow)}")
            time.sleep(delay / 2)
        except OSError:
            pass
    print(f"  ✓ Deleted {deleted} shadow files")

    # ── Stage 6: Drop ransom note ─────────────────────────────────────────────
    print("\n[Stage 6] Dropping ransom note...")
    note_path = os.path.join(base_dir, NOTE_NAME)
    with open(note_path, "w") as f:
        f.write(NOTE_TEXT)
    log(f"created {NOTE_NAME}")
    print(f"  ✓ Ransom note dropped: {NOTE_NAME}")

    # ── Stage 7: C2 beacon ───────────────────────────────────────────────────
    print("\n[Stage 7] C2 beacon attempt (connect to suspicious ports)...")
    for port in [4444, 1337, 31337]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            s.connect(("127.0.0.1", port))
            s.close()
            log(f"connected to port {port}")
        except (ConnectionRefusedError, OSError):
            log(f"port {port} refused (expected — syscall still traced)")

    print(f"\n{'='*55}")
    print(f"  Simulation complete!")
    suffix = f" + renamed to {ransom_ext}" if rename_files else " in place"
    print(f"  {len(renamed)} files encrypted{suffix}")
    print(f"  Check Ransom Shield terminal for THREAT alerts!")
    print(f"{'='*55}\n")

    # restore permissions so tempdir cleanup works
    for path in renamed:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def main():
    p = argparse.ArgumentParser(
        description="Ransom Shield — Sandbox Ransomware Simulator",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--files", type=int,   default=30,   help="Number of victim files")
    p.add_argument("--fast",  action="store_true",      help="No delays between operations")
    p.add_argument("--debug", action="store_true",      help="Print every file operation")
    p.add_argument("--dir",   type=str,   default=None, help="Sandbox directory (default: auto temp)")
    p.add_argument("--ext",   type=str,   default=RANSOM_EXT, help="Extension used when renaming files")
    p.add_argument("--no-rename", action="store_true", help="Encrypt in place without changing file extensions")
    args = p.parse_args()

    delay = 0.0 if args.fast else 0.02
    ransom_ext = args.ext if args.ext.startswith(".") else f".{args.ext}"

    if args.dir:
        os.makedirs(args.dir, exist_ok=True)
        run_simulation(args.dir, args.files, delay, args.debug,
                       ransom_ext=ransom_ext, rename_files=not args.no_rename)
    else:
        with tempfile.TemporaryDirectory(prefix="rs_sandbox_") as tmpdir:
            run_simulation(tmpdir, args.files, delay, args.debug,
                           ransom_ext=ransom_ext, rename_files=not args.no_rename)

    print("[SIM] Done.")


if __name__ == "__main__":
    main()
