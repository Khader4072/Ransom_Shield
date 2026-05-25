"""
generate_result_images.py
Generates all result analysis images for the presentation slides.
Run: python3 generate_result_images.py
Output: results/ directory
"""

import os
import pickle
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.gridspec import GridSpec
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix,
    roc_auc_score, roc_curve, precision_recall_curve
)

os.makedirs("results", exist_ok=True)

# ── Load model and data ────────────────────────────────────────────────────────
with open("ml/xgb_model.pkl",  "rb") as f: model  = pickle.load(f)
with open("ml/xgb_scaler.pkl", "rb") as f: scaler = pickle.load(f)
with open("ml/xgb_meta.pkl",   "rb") as f: meta   = pickle.load(f)

X, y = [], []
with open("data/training_dataset.csv") as f:
    next(f)
    for line in f:
        X.append([float(v) for v in line.strip().split(",")])
with open("data/training_labels.csv") as f:
    next(f)
    for line in f:
        y.append(int(line.strip()))

X = np.array(X, dtype=np.float32)
y = np.array(y)

X_train, X_val, y_train, y_val = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y
)
X_val_s = scaler.transform(X_val)
proba   = model.predict_proba(X_val_s)[:, 1]
thresh  = meta["threshold"]
y_pred  = (proba >= thresh).astype(int)

cm = confusion_matrix(y_val, y_pred)
TN, FP, FN, TP = cm[0,0], cm[0,1], cm[1,0], cm[1,1]

DARK_BG  = "#1e1e2e"
PANEL_BG = "#2a2a3e"
RED      = "#e05c5c"
GREEN    = "#50c878"
BLUE     = "#5b9cf6"
ORANGE   = "#f0a500"
PURPLE   = "#b57af0"
CYAN     = "#4ecdc4"
WHITE    = "#e8e8f0"
GREY     = "#888899"

# ─────────────────────────────────────────────────────────────────────────────
# IMAGE 1 — Confusion Matrix
# ─────────────────────────────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(7, 6), facecolor=DARK_BG)
ax.set_facecolor(DARK_BG)

data    = np.array([[TN, FP], [FN, TP]])
labels  = [["TN\n(Benign\nCorrect)", "FP\n(False\nAlarm)"],
           ["FN\n(Missed)", "TP\n(Detected)"]]
colors  = [[GREEN, RED], [ORANGE, GREEN]]
alphas  = [[0.85, 0.85], [0.85, 0.85]]

for i in range(2):
    for j in range(2):
        rect = mpatches.FancyBboxPatch(
            (j + 0.05, 1 - i + 0.05), 0.88, 0.88,
            boxstyle="round,pad=0.02",
            facecolor=colors[i][j], alpha=alphas[i][j],
            edgecolor="white", linewidth=1.2
        )
        ax.add_patch(rect)
        ax.text(j + 0.49, 1 - i + 0.55, str(data[i, j]),
                ha="center", va="center", fontsize=32, fontweight="bold",
                color="white", family="monospace")
        ax.text(j + 0.49, 1 - i + 0.22, labels[i][j],
                ha="center", va="center", fontsize=10, color="white", alpha=0.9)

ax.set_xlim(0, 2)
ax.set_ylim(0, 2)
ax.set_xticks([0.49, 1.49])
ax.set_xticklabels(["Predicted\nBenign", "Predicted\nRansomware"],
                   fontsize=12, color=WHITE)
ax.set_yticks([0.49, 1.49])
ax.set_yticklabels(["Actual\nRansomware", "Actual\nBenign"],
                   fontsize=12, color=WHITE, rotation=90, va="center")
ax.tick_params(colors=WHITE, length=0)
for spine in ax.spines.values():
    spine.set_visible(False)

ax.set_title("Confusion Matrix — XGBoost Validation Set (n=2,600)",
             fontsize=14, color=WHITE, fontweight="bold", pad=16)

sub = fig.add_axes([0.12, -0.04, 0.78, 0.08], facecolor=PANEL_BG)
sub.axis("off")
stats = [
    ("Precision", f"{TP/(TP+FP)*100:.1f}%", GREEN),
    ("Recall",    f"{TP/(TP+FN)*100:.1f}%", BLUE),
    ("F1-Score",  f"{2*TP/(2*TP+FP+FN)*100:.1f}%", ORANGE),
    ("Accuracy",  f"{(TP+TN)/(TP+TN+FP+FN)*100:.2f}%", PURPLE),
]
for idx, (lbl, val, col) in enumerate(stats):
    x = 0.13 + idx * 0.24
    sub.text(x, 0.7, val, ha="center", va="center",
             fontsize=16, fontweight="bold", color=col)
    sub.text(x, 0.1, lbl, ha="center", va="center",
             fontsize=10, color=GREY)

plt.tight_layout(pad=1.5)
plt.savefig("results/confusion_matrix.png", dpi=180, bbox_inches="tight",
            facecolor=DARK_BG)
plt.close()
print("[1/5] confusion_matrix.png saved")

# ─────────────────────────────────────────────────────────────────────────────
# IMAGE 2 — Metrics Bar Chart (per-class precision / recall / F1)
# ─────────────────────────────────────────────────────────────────────────────
from sklearn.metrics import precision_score, recall_score, f1_score

metrics = {
    "Precision": [
        precision_score(y_val, y_pred, pos_label=0),
        precision_score(y_val, y_pred, pos_label=1),
    ],
    "Recall": [
        recall_score(y_val, y_pred, pos_label=0),
        recall_score(y_val, y_pred, pos_label=1),
    ],
    "F1-Score": [
        f1_score(y_val, y_pred, pos_label=0),
        f1_score(y_val, y_pred, pos_label=1),
    ],
}

fig, ax = plt.subplots(figsize=(9, 5.5), facecolor=DARK_BG)
ax.set_facecolor(DARK_BG)

x     = np.arange(3)
width = 0.32
bars_b = [metrics[k][0] for k in metrics]
bars_r = [metrics[k][1] for k in metrics]

b1 = ax.bar(x - width/2, [v*100 for v in bars_b], width,
            color=GREEN, alpha=0.88, label="Benign", zorder=3,
            edgecolor="white", linewidth=0.5)
b2 = ax.bar(x + width/2, [v*100 for v in bars_r], width,
            color=RED, alpha=0.88, label="Ransomware", zorder=3,
            edgecolor="white", linewidth=0.5)

for bar in list(b1) + list(b2):
    h = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2, h + 0.4,
            f"{h:.1f}%", ha="center", va="bottom",
            fontsize=10, fontweight="bold", color=WHITE)

ax.set_xticks(x)
ax.set_xticklabels(list(metrics.keys()), fontsize=13, color=WHITE)
ax.set_ylabel("Score (%)", fontsize=12, color=WHITE)
ax.set_ylim(88, 104)
ax.set_yticks(range(88, 105, 2))
ax.tick_params(colors=WHITE)
for spine in ax.spines.values():
    spine.set_color(GREY)
    spine.set_linewidth(0.5)
ax.yaxis.grid(True, color=GREY, alpha=0.3, linestyle="--", zorder=0)
ax.set_facecolor(DARK_BG)

acc = (TP+TN)/(TP+TN+FP+FN)*100
auc = roc_auc_score(y_val, proba)
ax.axhline(acc, color=BLUE, linestyle="--", linewidth=1.4, alpha=0.8,
           label=f"Overall Accuracy {acc:.2f}%", zorder=2)

ax.legend(fontsize=11, facecolor=PANEL_BG, edgecolor=GREY,
          labelcolor=WHITE, loc="lower right")
ax.set_title(
    f"Per-Class Metrics — XGBoost Validation Set\n"
    f"Overall Accuracy: {acc:.2f}%  |  ROC-AUC: {auc:.4f}  |  Threshold: {thresh:.4f}",
    fontsize=13, color=WHITE, fontweight="bold", pad=12
)

plt.tight_layout(pad=1.5)
plt.savefig("results/metrics_barchart.png", dpi=180, bbox_inches="tight",
            facecolor=DARK_BG)
plt.close()
print("[2/5] metrics_barchart.png saved")

# ─────────────────────────────────────────────────────────────────────────────
# IMAGE 3 — Feature Importances
# ─────────────────────────────────────────────────────────────────────────────
feature_names = meta["feature_names"]
importances   = model.feature_importances_
ranked = sorted(zip(feature_names, importances), key=lambda x: x[1])

fig, ax = plt.subplots(figsize=(9, 6.5), facecolor=DARK_BG)
ax.set_facecolor(DARK_BG)

names  = [r[0].replace("_", " ") for r in ranked]
values = [r[1] * 100 for r in ranked]

bar_colors = []
highlight = {"ransom renames", "deletions", "kill calls", "delete ratio"}
for n in names:
    bar_colors.append(RED if n in highlight else BLUE)

bars = ax.barh(names, values, color=bar_colors, alpha=0.88,
               edgecolor="white", linewidth=0.4, zorder=3, height=0.65)

for bar, val in zip(bars, values):
    ax.text(val + 0.2, bar.get_y() + bar.get_height()/2,
            f"{val:.2f}%", va="center", fontsize=9.5,
            color=WHITE, fontweight="bold")

ax.set_xlabel("Feature Importance (%)", fontsize=12, color=WHITE)
ax.tick_params(colors=WHITE, labelsize=11)
for spine in ax.spines.values():
    spine.set_color(GREY)
    spine.set_linewidth(0.5)
ax.xaxis.grid(True, color=GREY, alpha=0.3, linestyle="--", zorder=0)
ax.set_facecolor(DARK_BG)

red_patch   = mpatches.Patch(color=RED,  alpha=0.88, label="Top discriminating features")
blue_patch  = mpatches.Patch(color=BLUE, alpha=0.88, label="Supporting features")
ax.legend(handles=[red_patch, blue_patch], fontsize=10,
          facecolor=PANEL_BG, edgecolor=GREY, labelcolor=WHITE, loc="lower right")

ax.set_title("XGBoost Feature Importances (All 18 Features)",
             fontsize=13, color=WHITE, fontweight="bold", pad=12)

plt.tight_layout(pad=1.5)
plt.savefig("results/feature_importances.png", dpi=180, bbox_inches="tight",
            facecolor=DARK_BG)
plt.close()
print("[3/5] feature_importances.png saved")

# ─────────────────────────────────────────────────────────────────────────────
# IMAGE 4 — ROC Curve + Precision-Recall Curve (side by side)
# ─────────────────────────────────────────────────────────────────────────────
fpr_arr, tpr_arr, _ = roc_curve(y_val, proba)
auc_val              = roc_auc_score(y_val, proba)
prec_arr, rec_arr, thr_arr = precision_recall_curve(y_val, proba)

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5.5), facecolor=DARK_BG)

# ROC
ax1.set_facecolor(DARK_BG)
ax1.plot(fpr_arr, tpr_arr, color=BLUE, linewidth=2.5,
         label=f"ROC Curve (AUC = {auc_val:.4f})", zorder=3)
ax1.fill_between(fpr_arr, tpr_arr, alpha=0.12, color=BLUE)
ax1.plot([0, 1], [0, 1], color=GREY, linestyle="--", linewidth=1, alpha=0.7)

tpr_at_thresh = tpr_arr[np.argmin(np.abs(fpr_arr - FP/(FP+TN)))]
ax1.scatter([FP/(FP+TN)], [TP/(TP+FN)], color=RED, s=90, zorder=5,
            label=f"Operating point (thresh={thresh:.3f})")

ax1.set_xlabel("False Positive Rate", fontsize=12, color=WHITE)
ax1.set_ylabel("True Positive Rate", fontsize=12, color=WHITE)
ax1.tick_params(colors=WHITE)
for spine in ax1.spines.values():
    spine.set_color(GREY); spine.set_linewidth(0.5)
ax1.yaxis.grid(True, color=GREY, alpha=0.25, linestyle="--")
ax1.xaxis.grid(True, color=GREY, alpha=0.25, linestyle="--")
ax1.legend(fontsize=10, facecolor=PANEL_BG, edgecolor=GREY, labelcolor=WHITE)
ax1.set_title("ROC Curve", fontsize=13, color=WHITE, fontweight="bold", pad=10)

# PR Curve
ax2.set_facecolor(DARK_BG)
ax2.plot(rec_arr, prec_arr, color=ORANGE, linewidth=2.5,
         label="Precision-Recall Curve", zorder=3)
ax2.fill_between(rec_arr, prec_arr, alpha=0.12, color=ORANGE)

op_prec = TP/(TP+FP) if (TP+FP) > 0 else 1.0
op_rec  = TP/(TP+FN)
ax2.scatter([op_rec], [op_prec], color=RED, s=90, zorder=5,
            label=f"Operating point\nP={op_prec:.3f}, R={op_rec:.3f}")

ax2.set_xlabel("Recall", fontsize=12, color=WHITE)
ax2.set_ylabel("Precision", fontsize=12, color=WHITE)
ax2.tick_params(colors=WHITE)
for spine in ax2.spines.values():
    spine.set_color(GREY); spine.set_linewidth(0.5)
ax2.yaxis.grid(True, color=GREY, alpha=0.25, linestyle="--")
ax2.xaxis.grid(True, color=GREY, alpha=0.25, linestyle="--")
ax2.legend(fontsize=10, facecolor=PANEL_BG, edgecolor=GREY, labelcolor=WHITE)
ax2.set_title("Precision-Recall Curve", fontsize=13, color=WHITE,
              fontweight="bold", pad=10)

fig.suptitle("XGBoost Classifier — Validation Set Performance Curves",
             fontsize=14, color=WHITE, fontweight="bold", y=1.01)
plt.tight_layout(pad=2.0)
plt.savefig("results/roc_pr_curves.png", dpi=180, bbox_inches="tight",
            facecolor=DARK_BG)
plt.close()
print("[4/5] roc_pr_curves.png saved")

# ─────────────────────────────────────────────────────────────────────────────
# IMAGE 5 — Training Dataset Composition (pie + bar)
# ─────────────────────────────────────────────────────────────────────────────
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5.5), facecolor=DARK_BG)

# Pie — data source breakdown
ax1.set_facecolor(DARK_BG)
sizes  = [5000, 5000, 2000, 1000]
clrs   = [GREEN, RED, CYAN, ORANGE]
labels = [
    "CSU Real-World\nBenign (5,000)",
    "CSU Real-World\nRansomware (5,000)",
    "Synthetic\nBenign (2,000)",
    "Synthetic\nRansomware (1,000)",
]
explode = (0.04, 0.04, 0.04, 0.04)
wedges, texts, autotexts = ax1.pie(
    sizes, labels=labels, colors=clrs, explode=explode,
    autopct="%1.1f%%", startangle=140,
    textprops={"color": WHITE, "fontsize": 10},
    wedgeprops={"edgecolor": DARK_BG, "linewidth": 1.5},
    pctdistance=0.78
)
for at in autotexts:
    at.set_fontsize(10)
    at.set_fontweight("bold")
    at.set_color(DARK_BG)

ax1.set_title("Training Dataset Composition\n(Total: 13,000 samples)",
              fontsize=13, color=WHITE, fontweight="bold", pad=10)

# Bar — class distribution
ax2.set_facecolor(DARK_BG)
categories = ["CSU\nReal-World", "Synthetic", "Total Dataset"]
benign_vals = [5000, 2000, 7000]
ransom_vals = [5000, 1000, 6000]

xpos  = np.arange(3)
width = 0.38
b1 = ax2.bar(xpos - width/2, benign_vals, width, color=GREEN,
             alpha=0.88, label="Benign", edgecolor="white",
             linewidth=0.5, zorder=3)
b2 = ax2.bar(xpos + width/2, ransom_vals, width, color=RED,
             alpha=0.88, label="Ransomware", edgecolor="white",
             linewidth=0.5, zorder=3)

for bar in list(b1) + list(b2):
    h = bar.get_height()
    ax2.text(bar.get_x() + bar.get_width()/2, h + 40,
             f"{h:,}", ha="center", va="bottom",
             fontsize=10, fontweight="bold", color=WHITE)

ax2.set_xticks(xpos)
ax2.set_xticklabels(categories, fontsize=12, color=WHITE)
ax2.set_ylabel("Number of Samples", fontsize=12, color=WHITE)
ax2.tick_params(colors=WHITE)
for spine in ax2.spines.values():
    spine.set_color(GREY); spine.set_linewidth(0.5)
ax2.yaxis.grid(True, color=GREY, alpha=0.3, linestyle="--", zorder=0)
ax2.legend(fontsize=11, facecolor=PANEL_BG, edgecolor=GREY, labelcolor=WHITE)
ax2.set_title("Class Distribution by Data Source",
              fontsize=13, color=WHITE, fontweight="bold", pad=10)

fig.suptitle(
    "Dataset: CSU Ransomware Dataset (CC BY 4.0) + Synthetic Profiles\n"
    "Ransomware Families: LockBit, Medusa, Akira, BlackBasta + 5 synthetic profiles",
    fontsize=11, color=GREY, y=1.02
)
plt.tight_layout(pad=2.0)
plt.savefig("results/dataset_composition.png", dpi=180, bbox_inches="tight",
            facecolor=DARK_BG)
plt.close()
print("[5/5] dataset_composition.png saved")

print("\nAll images saved to results/")
print("Files:")
for f in sorted(os.listdir("results")):
    size = os.path.getsize(f"results/{f}")
    print(f"  results/{f}  ({size//1024} KB)")
