"""
decision_engine.py
------------------
Module 6: Decision Engine

Project: Ransom Shield

The Decision Engine is the core of Ransom Shield's architecture.
It correlates outputs from ALL three detection layers:

  Layer 1: Signature-Based Detection  → fast, high-precision for known threats
  Layer 2: Behavioral Detection       → zero-day capable, proportional scoring
  Layer 3: Machine Learning (XGBoost) → probabilistic, real-world trained

Fusion strategy (in priority order):
  Rule 1 — Signature (HASH/EXTENSION/NOTE/ENTROPY) → immediate THREAT
  Rule 2 — Signature (PROCESS name only)           → WARNING; boost to THREAT
             if BEH or ML also fires
  Rule 3 — RANSOM_RENAME or COMBO_ENCRYPT in BEH   → immediate THREAT
             (unambiguous signals, zero benign process would trigger these)
  Rule 4 — BEH + ML both flagged                   → weighted combined score
             → THREAT if score >= 0.55, else WARNING
  Rule 5 — ML only (fresh, high-confidence)        → WARNING
  Rule 6 — BEH only                                → WARNING (or THREAT if
             confidence >= 0.70)
  Rule 7 — History escalation                      → WARNING → THREAT if
             sustained + ML corroborates

False-positive guards:
  - Cached ML results never trigger escalation or new alerts
  - Process-name-only signatures require corroboration
  - History escalation requires fresh, high-confidence ML agreement
  - Cooldown prevents alert spam per PID
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import time

from modules.behavioral_detector import BehavioralResult
from modules.signature_detector  import SignatureResult
from modules.ml_detector         import MLResult
from modules.event_collector     import FeatureVector

# ── Alert level constants ─────────────────────────────────────────────────────

ALERT_THREAT  = "THREAT"
ALERT_WARNING = "WARNING"
ALERT_CLEAN   = "CLEAN"

# ── Fusion thresholds ─────────────────────────────────────────────────────────

_BEH_ML_THREAT_THRESHOLD  = 0.55   # combined score to escalate BEH+ML to THREAT
_ML_ONLY_MIN_CONF         = 0.75   # minimum ML proba_ransom for ML-only WARNING
_BEH_ONLY_THREAT_CONF     = 0.70   # minimum BEH confidence for BEH-only THREAT
_HIST_ML_MIN_CONF         = 0.72   # minimum ML proba_ransom for history escalation
_HIST_WARN_COUNT          = 7      # consecutive WARNINGs needed to escalate
_ALERT_COOLDOWN           = 5.0    # seconds between repeated alerts for same PID


@dataclass
class DecisionRecord:
    """Final verdict for one evaluation pass on a process."""
    pid:        int
    comm:       str
    uid:        int
    timestamp:  float

    sig_result:  Optional[SignatureResult]  = None
    beh_result:  Optional[BehavioralResult] = None
    ml_result:   Optional[MLResult]         = None

    alert_level:   str        = ALERT_CLEAN
    combined_conf: float      = 0.0
    reasons:       List[str]  = field(default_factory=list)

    @property
    def is_threat(self) -> bool:
        return self.alert_level == ALERT_THREAT

    @property
    def is_warning(self) -> bool:
        return self.alert_level == ALERT_WARNING

    @property
    def is_flagged(self) -> bool:
        return self.alert_level != ALERT_CLEAN


@dataclass
class _ProcessHistory:
    """Tracks rolling verdict history per PID to catch slow/stealthy attacks."""
    pid:            int
    comm:           str
    verdicts:       List[str] = field(default_factory=list)
    last_seen:      float     = field(default_factory=time.time)
    total_threats:  int       = 0
    total_warnings: int       = 0

    MAX_HISTORY = 20

    def record(self, alert: str):
        self.verdicts.append(alert)
        if len(self.verdicts) > self.MAX_HISTORY:
            self.verdicts.pop(0)
        if alert == ALERT_THREAT:
            self.total_threats += 1
        elif alert == ALERT_WARNING:
            self.total_warnings += 1
        self.last_seen = time.time()

    @property
    def escalate_due_to_history(self) -> bool:
        """True if enough recent WARNINGs justify escalation to THREAT."""
        recent_warns = sum(1 for v in self.verdicts[-10:] if v == ALERT_WARNING)
        return recent_warns >= _HIST_WARN_COUNT


class DecisionEngine:
    """
    Fuses Signature + Behavioral + ML outputs into a single authoritative
    verdict per process evaluation cycle.
    """

    def __init__(self):
        self._history:         Dict[int, _ProcessHistory] = {}
        self._last_alert_time: Dict[int, float]           = {}

    # ── Main entry point ──────────────────────────────────────────────────────

    def evaluate(
        self,
        features:   FeatureVector,
        sig_result: SignatureResult,
        beh_result: BehavioralResult,
        ml_result:  MLResult,
    ) -> DecisionRecord:

        record = DecisionRecord(
            pid       = features.pid,
            comm      = features.comm,
            uid       = features.uid,
            timestamp = time.time(),
            sig_result  = sig_result,
            beh_result  = beh_result,
            ml_result   = ml_result,
        )

        ml_fresh = ml_result.model_used not in ("Cached",)
        ml_proba = ml_result.proba_ransom   # raw P(ransomware), always available

        # ── Rule 1: Strong signature match (HASH / EXTENSION / NOTE / ENTROPY) ─
        # These are high-precision signals — act immediately.
        if sig_result.is_flagged and sig_result.rule_type != "PROCESS":
            record.alert_level   = ALERT_THREAT
            record.combined_conf = 0.97
            record.reasons.extend([f"[SIG:{sig_result.rule_type}] {m}"
                                    for m in sig_result.matches])
            # Boost confidence if BEH or ML also flags (multi-layer confirmation)
            if beh_result.is_flagged or (ml_fresh and ml_result.is_flagged):
                record.combined_conf = 1.0
                record.reasons.append("[FUSE] Multi-layer confirmation")

        # ── Rule 2: Process-name-only signature ───────────────────────────────
        # Name can be spoofed — treat as WARNING unless corroborated.
        elif sig_result.is_flagged and sig_result.rule_type == "PROCESS":
            record.reasons.extend([f"[SIG:PROCESS] {m}" for m in sig_result.matches])
            if beh_result.is_flagged or (ml_fresh and ml_result.is_flagged):
                record.alert_level   = ALERT_THREAT
                record.combined_conf = 0.85
                record.reasons.append("[FUSE] Process name + BEH/ML corroboration")
            else:
                record.alert_level   = ALERT_WARNING
                record.combined_conf = 0.55

        # ── Rule 3: Unambiguous behavioral signals ────────────────────────────
        # RANSOM_RENAME  — file renamed to a known ransomware extension
        # COMBO_ENCRYPT  — truncate+write burst (in-place encryption pattern)
        # Both are near-zero false-positive signals → immediate THREAT.
        elif beh_result.is_flagged and any(
            r in beh_result.triggered
            for r in ("RANSOM_RENAME", "COMBO_ENCRYPT")
        ):
            record.alert_level   = ALERT_THREAT
            record.combined_conf = min(beh_result.confidence + 0.30, 1.0)
            record.reasons.extend([f"[BEH] {d}" for d in beh_result.details])
            if ml_fresh and ml_result.is_flagged:
                record.combined_conf = min(record.combined_conf + 0.10, 1.0)
                record.reasons.append(
                    f"[ML] {ml_result.model_used} P(ransom)={ml_proba:.3f} — confirms"
                )

        # ── Rule 4: BEH + ML both flag — weighted fusion ──────────────────────
        elif beh_result.is_flagged and ml_fresh and ml_result.is_flagged:
            # Weighted: BEH contributes 40%, ML raw probability 60%
            combined = 0.40 * beh_result.confidence + 0.60 * ml_proba
            record.combined_conf = round(combined, 3)
            record.reasons.extend([f"[BEH] {d}" for d in beh_result.details])
            record.reasons.append(
                f"[ML]  {ml_result.model_used} P(ransom)={ml_proba:.3f}"
            )
            if combined >= _BEH_ML_THREAT_THRESHOLD:
                record.alert_level = ALERT_THREAT
            else:
                record.alert_level = ALERT_WARNING

        # ── Rule 5: ML only flags (fresh, high-confidence) ───────────────────
        # Require proba_ransom >= _ML_ONLY_MIN_CONF to avoid marginal false flags.
        elif ml_fresh and ml_result.is_flagged and ml_proba >= _ML_ONLY_MIN_CONF:
            record.alert_level   = ALERT_WARNING
            record.combined_conf = round(ml_proba, 3)
            record.reasons.append(
                f"[ML]  {ml_result.model_used} P(ransom)={ml_proba:.3f}"
            )

        # ── Rule 6: BEH only flags ────────────────────────────────────────────
        # ML veto: if the model gives very low P(ransom) AND no definitive
        # behavioral signal fired (RANSOM_RENAME / COMBO_ENCRYPT), trust ML
        # over BEH — bulk benign tools (rsync, make, tar) routinely trigger
        # volume-based BEH rules but ML correctly classifies them as benign.
        elif beh_result.is_flagged:
            has_definitive = any(r in beh_result.triggered
                                 for r in ("RANSOM_RENAME", "COMBO_ENCRYPT",
                                           "KILLING_PROCESSES", "SUSPICIOUS_CONN"))
            ml_strongly_clean = ml_fresh and ml_proba < 0.05

            if ml_strongly_clean and not has_definitive:
                pass   # ML veto — suppress BEH-only noise for benign bulk ops
            else:
                record.combined_conf = beh_result.confidence
                record.reasons.extend([f"[BEH] {d}" for d in beh_result.details])
                if beh_result.confidence >= _BEH_ONLY_THREAT_CONF:
                    record.alert_level = ALERT_THREAT
                else:
                    record.alert_level = ALERT_WARNING

        # ── Rule 7: History escalation ────────────────────────────────────────
        # Slow/stealthy attacks show repeated WARNINGs over time.
        # Only escalate if ML also freshly agrees with high confidence —
        # prevents escalation of recurring benign processes.
        hist = self._get_history(features.pid, features.comm)
        hist.record(record.alert_level)

        if (record.alert_level == ALERT_WARNING
                and hist.escalate_due_to_history
                and ml_fresh
                and ml_proba >= _HIST_ML_MIN_CONF):
            record.alert_level   = ALERT_THREAT
            record.combined_conf = min(record.combined_conf + 0.20, 1.0)
            record.reasons.append(
                f"[HIST] {_HIST_WARN_COUNT}+ sustained warnings + "
                f"ML P(ransom)={ml_proba:.3f} → THREAT"
            )

        # ── Cooldown: suppress alert spam for the same PID ───────────────────
        now  = time.time()
        last = self._last_alert_time.get(features.pid, 0.0)
        if record.is_flagged and (now - last) < _ALERT_COOLDOWN:
            record.alert_level = ALERT_CLEAN   # suppress duplicate
        elif record.is_flagged:
            self._last_alert_time[features.pid] = now

        return record

    # ── History management ────────────────────────────────────────────────────

    def _get_history(self, pid: int, comm: str) -> _ProcessHistory:
        if pid not in self._history:
            self._history[pid] = _ProcessHistory(pid=pid, comm=comm)
        return self._history[pid]

    def purge_stale(self, max_age: float = 120.0):
        now   = time.time()
        stale = [pid for pid, h in self._history.items()
                 if now - h.last_seen > max_age]
        for pid in stale:
            del self._history[pid]

    def summary(self) -> Dict[int, _ProcessHistory]:
        return dict(self._history)
