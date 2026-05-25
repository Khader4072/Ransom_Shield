"""
ml_detector.py
--------------
Module 5: Machine Learning Detection (XGBoost — precision-tuned for low false positives)

Project: Ransom Shield

Model: XGBoost with high-precision threshold (0.65) and scale_pos_weight tuning.
       Falls back to rule-based heuristic when no trained model exists.

Training:
  - Features: 18-dimensional vector from FeatureVector.as_ml_vector()
  - Labels:   0 = benign,  1 = ransomware
  - Optimised for precision (low false positives), not raw accuracy

Usage:
    detector = MLDetector()
    result = detector.predict(feature_vector)

    # Training (called from ransom_shield.py --train):
    ml = MLDetector()
    ml.train(X, y)
"""

import os
import pickle
import warnings
from dataclasses import dataclass
from typing import Optional

from modules.event_collector import FeatureVector

XGB_MODEL_PATH  = "ml/xgb_model.pkl"
XGB_SCALER_PATH = "ml/xgb_scaler.pkl"
XGB_META_PATH   = "ml/xgb_meta.pkl"   # stores optimal threshold + feature names

# ── Decision thresholds ────────────────────────────────────────────────────────
# XGB_THRESHOLD is the DEFAULT; the actual value used at runtime is loaded from
# xgb_meta.pkl (written during training) so it matches the trained model exactly.
XGB_THRESHOLD   = 0.65   # fallback if no meta file exists
CONFIDENCE_HIGH = 0.80   # above this → MALICIOUS; else → SUSPICIOUS


@dataclass
class MLResult:
    pid:        int
    comm:       str
    label:      int         # 0=benign, 1=ransomware
    confidence: float       # model's P(ransomware) when label=1, P(benign) when label=0
    proba_ransom: float     # raw P(ransomware) — always available for engine fusion
    verdict:    str         # "CLEAN" | "SUSPICIOUS" | "MALICIOUS"
    model_used: str         # "XGBoost" | "FallbackHeuristic" | "Cached"

    @property
    def is_flagged(self) -> bool:
        return self.verdict != "CLEAN"


class MLDetector:
    """
    XGBoost-based ML detector tuned for minimal false positives.
    Falls back to a conservative rule heuristic when model is absent.

    Key design points:
      - Decision threshold is persisted from training (xgb_meta.pkl) so it
        matches the precision-recall optimisation done at train time.
      - predict() returns raw P(ransomware) in MLResult.proba_ransom so the
        DecisionEngine can use it directly for confidence-weighted fusion.
      - Cached verdicts use model_used="Cached" so the engine never escalates
        on stale results.
    """

    def __init__(self):
        self._model      = None
        self._scaler     = None
        self._model_type = "FallbackHeuristic"
        self._threshold  = XGB_THRESHOLD   # updated from meta file if available
        self._load_model()

    # ── Model loading ──────────────────────────────────────────────────────────

    def _load_model(self):
        if os.path.exists(XGB_MODEL_PATH):
            try:
                import xgboost as xgb  # noqa: F401 — validate install
                with open(XGB_MODEL_PATH, "rb") as f:
                    self._model = pickle.load(f)
                if os.path.exists(XGB_SCALER_PATH):
                    with open(XGB_SCALER_PATH, "rb") as f:
                        self._scaler = pickle.load(f)
                # Load persisted threshold from training
                if os.path.exists(XGB_META_PATH):
                    with open(XGB_META_PATH, "rb") as f:
                        meta = pickle.load(f)
                    self._threshold = meta.get("threshold", XGB_THRESHOLD)
                    print(f"[ML] Using trained threshold: {self._threshold:.3f}")
                self._model_type = "XGBoost"
                print(f"[ML] Loaded XGBoost model from {XGB_MODEL_PATH}")
            except ImportError:
                print("[ML] xgboost not installed — pip install xgboost. Using fallback heuristic.")
            except Exception as e:
                print(f"[ML] Could not load XGBoost model ({e}). Using fallback heuristic.")
        else:
            print("[ML] No XGBoost model found — using fallback heuristic. Run --train to build one.")

    # ── Prediction ─────────────────────────────────────────────────────────────

    def predict(self, features: FeatureVector) -> MLResult:
        if self._model is not None and self._model_type == "XGBoost":
            return self._predict_xgboost(features)
        return self._predict_fallback(features)

    def _predict_xgboost(self, features: FeatureVector) -> MLResult:
        """XGBoost inference with precision-tuned decision threshold."""
        vec = [features.as_ml_vector()]
        if self._scaler:
            vec = self._scaler.transform(vec)

        proba_ransom = float(self._model.predict_proba(vec)[0][1])

        if proba_ransom >= self._threshold:
            label   = 1
            conf    = proba_ransom
            verdict = "MALICIOUS" if proba_ransom >= CONFIDENCE_HIGH else "SUSPICIOUS"
        else:
            label   = 0
            conf    = 1.0 - proba_ransom   # P(benign)
            verdict = "CLEAN"

        return MLResult(
            pid=features.pid,
            comm=features.comm,
            label=label,
            confidence=conf,
            proba_ransom=proba_ransom,
            verdict=verdict,
            model_used="XGBoost",
        )

    def _predict_fallback(self, features: FeatureVector) -> MLResult:
        """
        Conservative rule-based fallback — only fires on very strong,
        unambiguous ransomware indicators to keep false positives near zero.
        Uses a proportional scoring approach: signals are scaled by how far
        above the threshold they are (not just binary present/absent).
        """
        score = 0.0

        # Tier-1: near-certain ransomware signals
        if features.ransom_renames >= 1:
            score += 0.55 * min(features.ransom_renames / 3.0, 1.0) + 0.20
        if features.kill_calls >= 1:
            score += 0.20
        if features.truncations >= 10:
            score += 0.15 * min(features.truncations / 20.0, 1.0) + 0.05

        # Tier-2: corroborating signals — individually weak, strong in combination
        if features.write_bursts >= 5:
            score += 0.10 * min(features.write_bursts / 10.0, 1.0)
        if features.renames >= 15:
            score += 0.10 * min(features.renames / 30.0, 1.0)
        if features.deletions >= 20:
            score += 0.08 * min(features.deletions / 40.0, 1.0)
        if features.suspicious_conns >= 1:
            score += 0.15
        if features.rename_ratio >= 0.6:
            score += 0.10 * min(features.rename_ratio / 1.0, 1.0)
        if features.chmods >= 8:
            score += 0.10 * min(features.chmods / 16.0, 1.0)
        if features.mmap_writes >= 30:
            score += 0.10 * min(features.mmap_writes / 60.0, 1.0)

        score = min(score, 1.0)
        thr   = self._threshold
        label = 1 if score >= thr else 0

        verdict = "CLEAN"
        if label == 1:
            verdict = "MALICIOUS" if score >= CONFIDENCE_HIGH else "SUSPICIOUS"

        return MLResult(
            pid=features.pid, comm=features.comm,
            label=label, confidence=score,
            proba_ransom=score,
            verdict=verdict, model_used="FallbackHeuristic",
        )

    # ── Training ───────────────────────────────────────────────────────────────

    def train(self, X: list, y: list, save: bool = True):
        """
        Train an XGBoost classifier on labeled behavioral feature data.

        Tuning goals:
          - scale_pos_weight  → corrects class imbalance, boosts recall on ransom
          - max_delta_step    → stabilises updates on imbalanced data
          - Precision-recall  → we optimise for F-beta (beta=0.5) to penalise FP
          - Decision threshold optimised on validation set to maximise precision
            while keeping recall >= 0.90

        X : list of 18-dim feature vectors (FeatureVector.as_ml_vector())
        y : list of int labels  0=benign, 1=ransomware
        """
        try:
            import xgboost as xgb
            from sklearn.preprocessing import StandardScaler
            from sklearn.model_selection import StratifiedKFold, train_test_split
            from sklearn.metrics import (classification_report,
                                         precision_recall_curve, confusion_matrix)
            import numpy as np
        except ImportError as e:
            print(f"[ML] Missing dependency: {e}")
            print("     pip install xgboost scikit-learn --break-system-packages")
            return

        X_np = np.array(X, dtype=np.float32)
        y_np = np.array(y, dtype=np.int32)

        n_benign  = int((y_np == 0).sum())
        n_ransom  = int((y_np == 1).sum())
        spw       = n_benign / max(n_ransom, 1)   # scale_pos_weight
        print(f"[TRAIN] Samples — benign: {n_benign}, ransomware: {n_ransom}, "
              f"scale_pos_weight: {spw:.2f}")

        X_train, X_val, y_train, y_val = train_test_split(
            X_np, y_np, test_size=0.20, random_state=42, stratify=y_np
        )

        # StandardScaler removes magnitude differences across features
        scaler  = StandardScaler()
        X_train = scaler.fit_transform(X_train)
        X_val   = scaler.transform(X_val)

        clf = xgb.XGBClassifier(
            n_estimators      = 400,
            max_depth         = 6,
            learning_rate     = 0.05,
            subsample         = 0.8,
            colsample_bytree  = 0.8,
            min_child_weight  = 5,        # prevents over-fit on small benign clusters
            gamma             = 1.0,      # minimum gain to make a split
            scale_pos_weight  = spw,      # compensate class imbalance
            max_delta_step    = 1,        # stabilises imbalanced-data updates
            eval_metric       = "logloss",
            random_state      = 42,
            n_jobs            = -1,
        )
        clf.fit(
            X_train, y_train,
            eval_set=[(X_val, y_val)],
            verbose=False,
        )

        # ── Find decision threshold that maximises precision @ recall >= 0.90 ──
        proba_val    = clf.predict_proba(X_val)[:, 1]
        precisions, recalls, thresholds = precision_recall_curve(y_val, proba_val)

        best_thresh = XGB_THRESHOLD   # default fallback
        best_prec   = 0.0
        for prec, rec, thr in zip(precisions, recalls, thresholds):
            if rec >= 0.90 and prec > best_prec:
                best_prec   = prec
                best_thresh = float(thr)

        print(f"[TRAIN] Optimal threshold: {best_thresh:.3f}  "
              f"(precision={best_prec:.3f} @ recall≥0.90)")

        y_pred = (proba_val >= best_thresh).astype(int)
        print("\n── XGBoost Training Report ─────────────────────────────")
        print(classification_report(y_val, y_pred, target_names=["Benign", "Ransomware"]))
        cm = confusion_matrix(y_val, y_pred)
        print(f"Confusion matrix:\n  TN={cm[0,0]}  FP={cm[0,1]}\n  FN={cm[1,0]}  TP={cm[1,1]}")

        # ── Feature importance report ─────────────────────────────────────────
        feature_names = FeatureVector.ML_FEATURE_NAMES
        importances   = clf.feature_importances_
        ranked = sorted(zip(feature_names, importances), key=lambda x: -x[1])
        print("\n── Feature Importances (top 10) ─────────────────────────")
        for fname, imp in ranked[:10]:
            bar = "█" * int(imp * 40)
            print(f"  {fname:22s}: {imp:.4f}  {bar}")
        print("────────────────────────────────────────────────────────\n")

        if save:
            os.makedirs("ml", exist_ok=True)
            meta = {
                "threshold":     best_thresh,
                "feature_names": feature_names,
                "n_train":       len(X_train),
                "n_benign":      n_benign,
                "n_ransom":      n_ransom,
                "precision":     best_prec,
            }
            with open(XGB_MODEL_PATH,  "wb") as f: pickle.dump(clf,    f)
            with open(XGB_SCALER_PATH, "wb") as f: pickle.dump(scaler, f)
            with open(XGB_META_PATH,   "wb") as f: pickle.dump(meta,   f)
            print(f"[ML] XGBoost model saved → {XGB_MODEL_PATH}")
            print(f"[ML] Scaler saved        → {XGB_SCALER_PATH}")
            print(f"[ML] Metadata saved      → {XGB_META_PATH}")

        self._model      = clf
        self._scaler     = scaler
        self._model_type = "XGBoost"
        self._threshold  = best_thresh
