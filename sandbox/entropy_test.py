
SAFE_EXTENSIONS = {
    ".zip", ".gz", ".xz", ".7z",
    ".mp4", ".mkv", ".mp3",
    ".jpg", ".jpeg", ".png",
    ".pdf", ".iso"
}

def is_safe_file(path: str) -> bool:
    import os
    _, ext = os.path.splitext(path.lower())
    return ext in SAFE_EXTENSIONS

#!/usr/bin/env python3
"""
entropy_test.py
---------------
Dedicated test for Ransom Shield entropy detection.

Unlike the main simulator which does many things at once,
this script ONLY writes high-entropy data to files — making
it easy to isolate and verify entropy detection specifically.

What it does:
  1. Creates large files (> 64KB each) so entropy sampling works
  2. Writes os.urandom() data — maximum entropy (7.99/8.0)
  3. Writes slowly so the monitor has time to sample each file
  4. Does NOT rename files — so the path stays valid for sampling
  5. Repeats enough times to cross the HIGH_ENTROPY_COUNT = 1 threshold

Usage:
    # With monitor running in another terminal:
    python3 sandbox/entropy_test.py

Expected output from Ransom Shield monitor:
    [THREAT/WARNING] → [SIG] HIGH_ENTROPY_WRITE: 7.99/8.0 (3 high-entropy writes)
"""

import os
import sys
import time
import tempfile
import argparse

def run_entropy_test(n_files: int = 10, file_size: int = 131072, delay: float = 0.1):
    """
    Write high-entropy data to files and pause between each write
    to give the monitor time to sample the file content.

    n_files   : number of files to write (more = stronger signal)
    file_size : bytes per file (must be > 4096 = ENTROPY_MIN_BYTES)
    delay     : seconds to wait after each write (gives monitor time to sample)
    """

    print(f"\n{'='*55}")
    print(f"  Ransom Shield — Entropy Detection Test")
    print(f"  Files:     {n_files}")
    print(f"  File size: {file_size // 1024} KB per file")
    print(f"  Delay:     {delay}s between writes")
    print(f"  Total:     {n_files * file_size // 1024} KB of encrypted-looking data")
    print(f"{'='*55}\n")

    print("This test writes high-entropy (encrypted-looking) data.")
    print("Watch your Ransom Shield terminal for:")
    print("  [SIG] HIGH_ENTROPY_WRITE: 7.99/8.0\n")

    written_files = []

    with tempfile.TemporaryDirectory(prefix="rs_entropy_test_") as tmpdir:
        print(f"[*] Sandbox directory: {tmpdir}")
        print(f"[*] Writing {n_files} high-entropy files...\n")

        for i in range(1, n_files + 1):

            filepath = os.path.join(tmpdir, f"encrypted_file_{i:03d}.bin")

            # Open the file — this triggers EVT_OPEN
            # The signature detector records: this PID has this file open
            with open(filepath, 'wb') as f:

                # Write high-entropy data in multiple chunks
                # Each chunk write may trigger EVT_WRITE if 512KB boundary crossed
                chunk_size = min(file_size, 65536)   # 64KB chunks
                bytes_written = 0

                while bytes_written < file_size:
                    chunk = os.urandom(chunk_size)   # max entropy data
                    f.write(chunk)
                    bytes_written += len(chunk)
                    f.flush()   # force write to disk so monitor can read it

                    # Small pause AFTER writing — lets monitor sample the file
                    # while it is still open at the original path
                    time.sleep(delay)

            written_files.append(filepath)

            # Calculate and show entropy of what we just wrote
            with open(filepath, 'rb') as f:
                sample = f.read(65536)
            entropy = _calculate_entropy(sample)

            print(f"  File {i:3d}: {os.path.basename(filepath)}  "
                  f"entropy={entropy:.3f}/8.0  "
                  f"size={file_size//1024}KB  "
                  f"{'>>> HIGH ENTROPY' if entropy >= 7.5 else '(normal)'}")

        print(f"\n[*] All {n_files} files written.")
        print(f"[*] If entropy detection is working, you should have seen alerts above.")
        print(f"[*] Cleaning up sandbox directory...\n")

    print(f"{'='*55}")
    print(f"  Entropy test complete.")
    print(f"  Check Ransom Shield terminal for [SIG] HIGH_ENTROPY_WRITE alerts.")
    print(f"{'='*55}\n")


def _calculate_entropy(data: bytes) -> float:
    """Shannon entropy — same formula as signature_detector.py."""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    total   = len(data)
    entropy = 0.0
    import math
    for count in freq:
        if count == 0:
            continue
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def main():
    parser = argparse.ArgumentParser(
        description="Ransom Shield — Entropy Detection Test",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--files",
        type=int,
        default=10,
        help="Number of high-entropy files to write"
    )
    parser.add_argument(
        "--size",
        type=int,
        default=131072,
        help="Bytes per file (must be > 4096)"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.15,
        help="Seconds to pause after each write (gives monitor time to sample)"
    )
    args = parser.parse_args()

    if args.size < 4096:
        print("[ERROR] --size must be at least 4096 bytes (entropy minimum sample size)")
        sys.exit(1)

    run_entropy_test(
        n_files   = args.files,
        file_size = args.size,
        delay     = args.delay,
    )


if __name__ == "__main__":
    main()
