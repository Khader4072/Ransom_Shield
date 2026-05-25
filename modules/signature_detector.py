"""
signature_detector.py
---------------------
Module 4: Signature-Based Detection

Project: Ransom Shield

Detects KNOWN and UNKNOWN ransomware using five detection methods:

  1. Known ransomware file extensions (.locked, .wncry, etc.)
  2. Ransom note filenames (README_FOR_DECRYPT.txt, HOW_TO_DECRYPT.html ...)
  3. Known malicious process names
  4. File hash matching (SHA-256 against known-bad hash database)
  5. Entropy analysis — encrypted ransomware output normally has high entropy.
     Since archives/media can also look random, entropy is treated as a
     repeated per-process pattern rather than a one-file verdict.

Entropy explained:
  Shannon entropy measures how random/unpredictable a byte sequence is.
  Score ranges from 0.0 (all identical bytes) to 8.0 (perfectly random).

  Normal text file   : entropy ~3.5 - 5.0   (predictable English text)
  Compressed file    : entropy ~7.0 - 8.0   (zip/gz/media can look random)
  Encrypted file     : entropy ~7.8 - 8.0   (AES/ChaCha output = near-random)

  Ransomware usually produces high-entropy output because encryption makes
  data indistinguishable from random bytes. We flag processes that repeatedly
  write high-entropy data to many files.
"""

import hashlib
import math
import os
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from modules.shield_types import RSEvent, EVT_OPEN, EVT_RENAME, EVT_WRITE

# ── Tunable constants ─────────────────────────────────────────────────────────

# Entropy threshold — data above this score is considered encrypted
# 7.5 is a safe cutoff: normal files never reach it, encrypted files always do
ENTROPY_THRESHOLD = 7.85

# Minimum bytes needed before making an entropy judgement
# Too few bytes gives unreliable measurements
ENTROPY_MIN_BYTES     = 4096     # 4 KB

# Maximum bytes to read per entropy sample (performance cap)
ENTROPY_MAX_BYTES     = 65536    # 64 KB

# How many different high-entropy files before flagging a process.
# A single ZIP/video/download can legitimately score near 8.0.
HIGH_ENTROPY_COUNT = 2

# File size limit for hash checking (larger files too slow to hash live)
HASH_MAX_FILE_SIZE    = 5 * 1024 * 1024   # 5 MB

# Process executable hashes are checked only once per PID, so a higher cap is
# acceptable and prevents missed known-malware binaries larger than 5 MB.
PROCESS_HASH_MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB

# A single .locked/.enc file can be benign or an old test artifact. Repeated
# renames to ransomware-like suffixes are a much stronger signal.
RANSOM_EXTENSION_COUNT = 3

BENIGN_HIGH_ENTROPY_EXTENSIONS: frozenset = frozenset({
    ".7z", ".apk", ".bz2", ".deb", ".dmg", ".gif", ".gz", ".iso",
    ".jar", ".jpeg", ".jpg", ".m4a", ".mkv", ".mov", ".mp3", ".mp4",
    ".ogg", ".pdf", ".png", ".rar", ".rpm", ".tar", ".tgz", ".webm",
    ".webp", ".xz", ".zip", ".zst",
})

# ── Signature databases ───────────────────────────────────────────────────────

# Extensions that are EXCLUSIVELY produced by ransomware — no benign software
# uses these suffixes.  A single rename to one of these = immediate THREAT.
RANSOM_EXTENSIONS_DEFINITE: frozenset = frozenset({
    ".wncry", ".wnry", ".WNCRY",          # WannaCry
    ".lockbit", ".lockbit3",              # LockBit 2/3
    ".conti",                             # Conti
    ".babuk",                             # Babuk
    ".avoslinux",                         # AvosLocker
    ".blackcat", ".alphv",               # BlackCat/ALPHV
    ".play",                              # Play Ransomware
    ".akira",                             # Akira
    ".medusa",                            # Medusa
    ".blackbasta",                        # BlackBasta
    ".noname",                            # NoName ransomware
    ".clop", ".ci0p",                    # Cl0p
    ".royal",                             # Royal
    ".hive",                              # Hive
    ".darkside",                          # DarkSide
    ".revil", ".sodinokibi",             # REvil/Sodinokibi
    ".ryuk",                              # Ryuk
    ".gnncry", ".GNNCRY",             # GonnaCry (Linux academic ransomware)
})

RANSOM_EXTENSIONS: frozenset = frozenset({
    ".locked", ".crypt", ".enc", ".encrypted", ".crypted",
    ".locky",  ".zepto", ".cerber", ".wnry",    ".wncry",
    ".sage",   ".globe", ".dharma", ".onion",   ".pay2me",
    ".WNCRY",  ".LOCKED", ".CRYPT", ".ENC",     ".crypto",
    ".ncrt",   ".encrt", ".NCRT",   ".ENCRT",
    ".crypz",  ".fucked", ".ecc",   ".ezz",     ".exx",
    ".vvv",                ".micro",
    ".zepto",  ".thor",   ".aesir", ".zzzzz",   ".R5A",
    # 2022-2024 additions
    ".lockbit", ".lockbit3", ".conti",  ".babuk",  ".avoslinux",
    ".blackcat", ".alphv",  ".play",   ".akira",  ".medusa",
    ".blackbasta", ".noname", ".clop", ".ci0p",   ".royal",
    ".hive",   ".darkside",".revil",  ".sodinokibi",
    ".ryuk",   ".cuba",    ".lorenz", ".diavol", ".atomsilo",
    ".redeemer", ".snatch", ".mount", ".yanluowang",
    ".gnncry",   ".GNNCRY",
    ".maze",     ".MAZE",       # Maze
    ".petya",    ".nopetya",   # Petya/NotPetya (disk-wiping variant)
})

RANSOM_EXTENSIONS_LOWER:          frozenset = frozenset(ext.lower() for ext in RANSOM_EXTENSIONS)
RANSOM_EXTENSIONS_DEFINITE_LOWER: frozenset = frozenset(ext.lower() for ext in RANSOM_EXTENSIONS_DEFINITE)

RANSOM_NOTE_NAMES: frozenset = frozenset({
    "how_to_decrypt.txt",         "how_to_decrypt.html",
    "readme_for_decrypt.txt",     "readme_to_decrypt.txt",
    "decrypt_instructions.txt",   "how_to_recover_files.txt",
    "restore_files.txt",          "files_are_encrypted.txt",
    "recovery_key.txt",           "ransom.txt",
    "encrypted.txt",              "message.txt",
    "_how_to_decrypt_my_files.txt",
    "!!!_important_readme_!!!.txt",
    "your_files_are_encrypted.html",
    # 2022-2024 families
    "readme.lockbit",             "restore-my-files.txt",
    "!readme_warning!.txt",       "read_me_for_decription.txt",
    "conti_readme.txt",           "babuk.contact.txt",
    "!_black_kingdom_recovery.txt",
    "!read_me_to_decrypt_files!.txt",
    "how_to_back_files.html",     "decrypt_file.txt",
    "!akira_readme.txt",          "readme_akira.txt",
    "!read_this_file.txt",        "mediatek_readme.txt",
    "!how_to_decrypt.txt",        "clop-readme.txt",
    "royal_readme.txt",           "read_me.hive",
    "!!read_me_to_decrypt_my_files!!.txt",
})

MALICIOUS_PROCESSES: frozenset = frozenset({
    "wannacry", "wcry", "wana", "cryptolocker", "locky",
    "cryptowall", "teslacrypt", "cerber", "petya", "notpetya",
    "ryuk", "sodinokibi", "revil", "darkside", "lockbit",
    "conti", "blackmatter", "blackcat", "alphv", "hive",
    "babuk", "avoslocker", "cl0p", "clop", "royal",
    "akira", "medusa", "blackbasta", "play", "cuba",
    "lorenz", "diavol", "yanluowang", "snatch",
    "gonnacry", "gonnacry.py",
    "dharma",   "crysis",       # Dharma/Crysis (same family)
    "maze",
    "petya",    "notpetya",    # already present but add aliases
})

# Known-bad SHA-256 hashes — loaded from data/known_hashes.txt at startup
_KNOWN_BAD_HASHES: set = set()


def load_hash_database(path: str = "data/known_hashes.txt"):
    """Load known-bad SHA-256 hashes from a text file (one per line)."""
    global _KNOWN_BAD_HASHES
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            h = line.split()[0].lower()   # first token only — rest is comment
            if len(h) == 64:              # SHA-256 = exactly 64 hex chars
                _KNOWN_BAD_HASHES.add(h)
    if _KNOWN_BAD_HASHES:
        print(f"[SIG] Loaded {len(_KNOWN_BAD_HASHES)} known-bad hashes")


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class SignatureResult:
    pid:       int
    comm:      str
    matches:   List[str] = field(default_factory=list)
    verdict:   str       = "CLEAN"
    rule_type: str       = ""   # EXTENSION / NOTE / PROCESS / HASH / ENTROPY

    @property
    def is_flagged(self) -> bool:
        return self.verdict != "CLEAN"


# ── Main detector class ───────────────────────────────────────────────────────

class SignatureDetector:
    """
    Checks every incoming kernel event against all signature databases
    AND performs entropy analysis to catch unknown ransomware families.

    How entropy detection works:
      - When EVT_OPEN fires, we record which file the PID opened for writing.
      - When EVT_WRITE fires for that PID, we read a sample of the file.
      - We calculate Shannon entropy of the sample.
      - If entropy >= 7.5, this write produced encrypted/compressed data.
      - After HIGH_ENTROPY_COUNT such events, we flag the process.
      - This catches any ransomware regardless of hash or extension.
    """

    def __init__(self):
        # Inode-keyed hash cache: avoids re-hashing the same file repeatedly
        self._hash_cache:    Dict[Tuple, str] = {}
        self._hash_cache_max = 10_000

        # Per-PID set of high-entropy paths seen so far
        self._entropy_paths: Dict[int, set] = defaultdict(set)

        # Per-PID count of ransomware-extension renames seen so far
        self._ransom_ext_counts: Dict[int, int] = defaultdict(int)

        # Most recent write-intent open path per PID
        # Used to know which file to sample when EVT_WRITE arrives
        self._pid_open_path:  Dict[int, str] = {}

        # Avoid hashing the same executable on every syscall event
        self._process_hash_checked: set = set()

    # ── Main entry point ──────────────────────────────────────────────────────

    def analyze(self, event: RSEvent) -> SignatureResult:
        """
        Analyse one kernel event. Returns SignatureResult.
        Must be fast — called on every single event.
        """
        result = SignatureResult(pid=event.pid, comm=event.comm_str)

        # ── 1. Running executable hash check ─────────────────────────────────
        # Hashing files opened for writing misses the actual malware executable:
        # execve does not show up as an EVT_OPEN in this collector.
        if _KNOWN_BAD_HASHES and event.pid not in self._process_hash_checked:
            self._process_hash_checked.add(event.pid)
            proc_hash = self._hash_process_exe(event.pid)
            if proc_hash and proc_hash in _KNOWN_BAD_HASHES:
                result.matches.append(f"KNOWN_PROCESS_HASH: {proc_hash[:16]}...")
                result.rule_type = "HASH"

        # ── 2. Process name check ─────────────────────────────────────────────
        if event.comm_str.lower() in MALICIOUS_PROCESSES:
            result.matches.append(f"PROCESS_NAME: {event.comm_str}")
            if not result.rule_type:
                result.rule_type = "PROCESS"

        # ── 3. Extension and ransom note filename check ───────────────────────
        if event.event_type in (EVT_OPEN, EVT_RENAME):
            # For rename: check the NEW name (destination path)
            # For open:   check the source path
            path = (event.path_dst_str
                    if event.event_type == EVT_RENAME
                    else event.path_src_str)

            _, ext   = os.path.splitext(path.lower())
            basename = os.path.basename(path).lower()

            if ext in RANSOM_EXTENSIONS_LOWER:
                self._ransom_ext_counts[event.pid] += 1
                count = self._ransom_ext_counts[event.pid]
                if event.event_type == EVT_RENAME:
                    # Single rename to a DEFINITE ransomware extension → THREAT immediately
                    if ext in RANSOM_EXTENSIONS_DEFINITE_LOWER:
                        result.matches.append(
                            f"RANSOM_EXT_DEFINITE: {ext} (exclusively ransomware extension)"
                        )
                        result.rule_type = "EXTENSION"
                    elif count >= RANSOM_EXTENSION_COUNT:
                        result.matches.append(
                            f"RANSOM_EXT_MASS: {ext} ({count} ransomware-extension renames)"
                        )
                        result.rule_type = "EXTENSION"

            if basename in RANSOM_NOTE_NAMES:
                result.matches.append(f"RANSOM_NOTE: {basename}")
                result.rule_type = "NOTE"

            # Track which file this PID has open for writing
            # The entropy check needs this when EVT_WRITE arrives later
            if event.event_type == EVT_OPEN and event.path_src_str:
                self._pid_open_path[event.pid] = event.path_src_str

        # ── 4. SHA-256 hash check against known-bad database ─────────────────
        # This catches known bad files if they are opened directly; running
        # process detection is handled above through /proc/<pid>/exe.
        if event.event_type == EVT_OPEN and _KNOWN_BAD_HASHES and event.path_src_str:
            try:
                path = self._resolve_event_path(event.pid, event.path_src_str)
                stat_info = os.stat(path)
                inode_key = (stat_info.st_dev, stat_info.st_ino)

                if inode_key in self._hash_cache:
                    file_hash = self._hash_cache[inode_key]
                else:
                    file_hash = self._hash_file(path)
                    if file_hash and len(self._hash_cache) < self._hash_cache_max:
                        self._hash_cache[inode_key] = file_hash

                if file_hash and file_hash in _KNOWN_BAD_HASHES:
                    result.matches.append(f"KNOWN_HASH: {file_hash[:16]}...")
                    result.rule_type = "HASH"

            except (OSError, PermissionError):
                pass

        # ── 5. Entropy analysis on write events ───────────────────────────────
        if event.event_type == EVT_WRITE:
            entropy_match = self._check_entropy(event.pid, event.path_src_str)
            if entropy_match:
                result.matches.append(entropy_match)
                result.rule_type = "ENTROPY"

        # ── Set final verdict ─────────────────────────────────────────────────
        if result.matches:
            result.verdict = "MALICIOUS"

        return result

    # ── Entropy detection ─────────────────────────────────────────────────────

    def _check_entropy(self, pid: int, event_path: str = "") -> Optional[str]:
        """
        Sample the file written by this PID and measure entropy.
        Returns a match string if high entropy detected, None otherwise.
        """
        path = event_path or self._pid_open_path.get(pid)
        if not path:
            return None     # don't know which file this PID is writing

        _, ext = os.path.splitext(path.lower())
        if ext in BENIGN_HIGH_ENTROPY_EXTENSIONS:
            return None

        try:
            path = self._resolve_event_path(pid, path)
            file_size = os.path.getsize(path)
            if file_size < ENTROPY_MIN_BYTES:
                return None     # too small for reliable measurement

            # Read a sample — cap at ENTROPY_MAX_BYTES for performance
            sample_size = min(file_size, ENTROPY_MAX_BYTES)
            with open(path, "rb") as f:
                data = f.read(sample_size)

            if len(data) < ENTROPY_MIN_BYTES:
                return None

            entropy = self._shannon_entropy(data)

            if entropy >= ENTROPY_THRESHOLD:
                self._entropy_paths[pid].add(path)
                count = len(self._entropy_paths[pid])

                if count >= HIGH_ENTROPY_COUNT:
                    return (
                        f"HIGH_ENTROPY_WRITE: {entropy:.3f}/8.0 "
                        f"({count} high-entropy files) — encrypted output pattern detected"
                    )

        except (OSError, PermissionError, ValueError):
            pass    # file may be deleted, locked, or mid-write

        return None

    @staticmethod
    def _shannon_entropy(data: bytes) -> float:
        """
        Calculate Shannon entropy of a byte sequence.

        H = -sum( p(x) * log2(p(x)) )  for each unique byte value x
        where p(x) = count(x) / len(data)

        Returns value in range [0.0, 8.0]:
          0.0 = all bytes identical (e.g. b'AAAA...')
          8.0 = perfectly uniform distribution across all 256 byte values
               (what AES-encrypted data looks like)
        """
        if not data:
            return 0.0

        # Count occurrences of each possible byte value (0-255)
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1

        total   = len(data)
        entropy = 0.0

        for count in freq:
            if count == 0:
                continue            # log2(0) undefined — skip absent bytes
            p       = count / total
            entropy -= p * math.log2(p)

        return entropy

    # ── Hash helper ───────────────────────────────────────────────────────────

    @staticmethod
    def _hash_file(path: str, max_size: int = HASH_MAX_FILE_SIZE) -> Optional[str]:
        """SHA-256 hash a file. Returns lowercase hex string or None."""
        try:
            if not os.path.isfile(path):
                return None
            if os.path.getsize(path) > max_size:
                return None     # too large — skip for runtime performance
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (OSError, PermissionError):
            return None

    def _hash_process_exe(self, pid: int) -> Optional[str]:
        """Hash the executable backing a running process."""
        try:
            exe_path = os.readlink(f"/proc/{pid}/exe")
        except (FileNotFoundError, PermissionError, OSError):
            return None
        return self._hash_file(exe_path, max_size=PROCESS_HASH_MAX_FILE_SIZE)

    @staticmethod
    def _resolve_event_path(pid: int, path: str) -> str:
        """Resolve relative syscall paths against the emitting process cwd."""
        if not path or os.path.isabs(path):
            return path
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
            return os.path.normpath(os.path.join(cwd, path))
        except (FileNotFoundError, PermissionError, OSError):
            return path

    # ── Cleanup ───────────────────────────────────────────────────────────────

    def purge_stale(self):
        """Clear per-PID tracking state. Called every 60 seconds by main loop."""
        self._entropy_paths.clear()
        self._ransom_ext_counts.clear()
        self._pid_open_path.clear()
        self._process_hash_checked.clear()
        # Note: hash cache is NOT cleared — it is keyed by inode, not PID
