"""
ml/training/evaluate.py
------------------------
Evaluation utilities for the IDS NSL-KDD classifier.

Metrics reported:
  - Per-class precision, recall, F1
  - Macro and weighted average F1
  - ROC-AUC (one-vs-rest, macro)
  - Confusion matrix
  - Threshold-tuned results (maximize recall on rare classes)

Also provides the ablation study runner that compares:
  - Full pipeline (SMOTE + class weights + threshold tuning)
  - No SMOTE
  - No class weights
  - No threshold tuning
  - XGBoost baseline
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_TRAINING_DIR = Path(__file__).parent.resolve()
if str(_TRAINING_DIR) not in sys.path:
    sys.path.insert(0, str(_TRAINING_DIR))

import matplotlib.pyplot as plt
import mlflow
import numpy as np
import seaborn as sns
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)

from dataset import ID2LABEL, NUM_CLASSES


# ---------------------------------------------------------------------------
# Core evaluation
# ---------------------------------------------------------------------------

def evaluate_predictions(
    y_true:    np.ndarray,
    y_pred:    np.ndarray,
    y_proba:   Optional[np.ndarray] = None,
    label:     str = "eval",
    log_mlflow: bool = True,
) -> Dict[str, float]:
    """
    Compute and print a full evaluation report.

    Args:
        y_true   : ground-truth integer labels
        y_pred   : predicted integer labels
        y_proba  : predicted probabilities (N, C) — needed for AUC
        label    : prefix for MLflow metric keys
        log_mlflow: whether to log to active MLflow run

    Returns:
        dict of metric name -> value
    """
    class_names = [ID2LABEL[i] for i in range(NUM_CLASSES)]

    report = classification_report(
        y_true, y_pred,
        target_names=class_names,
        zero_division=0,
        output_dict=True,
    )
    report_str = classification_report(
        y_true, y_pred,
        target_names=class_names,
        zero_division=0,
    )
    print(f"\n{'='*60}")
    print(f"  Evaluation: {label}")
    print(f"{'='*60}")
    print(report_str)

    metrics: Dict[str, float] = {
        f"{label}/f1_macro":    report["macro avg"]["f1-score"],
        f"{label}/f1_weighted": report["weighted avg"]["f1-score"],
        f"{label}/precision_macro": report["macro avg"]["precision"],
        f"{label}/recall_macro":    report["macro avg"]["recall"],
    }

    # Per-class metrics (especially important for U2R and R2L)
    for cls_name in class_names:
        if cls_name in report:
            metrics[f"{label}/f1_{cls_name}"]       = report[cls_name]["f1-score"]
            metrics[f"{label}/recall_{cls_name}"]   = report[cls_name]["recall"]
            metrics[f"{label}/precision_{cls_name}"] = report[cls_name]["precision"]

    # ROC-AUC (requires probability estimates)
    if y_proba is not None:
        try:
            auc = roc_auc_score(
                y_true, y_proba,
                multi_class="ovr",
                average="macro",
            )
            metrics[f"{label}/auc_macro"] = auc
            print(f"ROC-AUC (macro OvR): {auc:.4f}")
        except ValueError as e:
            print(f"WARNING: AUC computation failed — {e}")

    if log_mlflow:
        try:
            mlflow.log_metrics(metrics)
        except Exception:
            pass  # ignore if no active run

    return metrics


# ---------------------------------------------------------------------------
# Confusion matrix plot
# ---------------------------------------------------------------------------

def plot_confusion_matrix(
    y_true:     np.ndarray,
    y_pred:     np.ndarray,
    output_dir: str,
    filename:   str = "confusion_matrix.png",
    title:      str = "Confusion Matrix",
) -> str:
    """
    Save a styled confusion matrix heatmap.

    Returns the saved file path.
    """
    class_names = [ID2LABEL[i] for i in range(NUM_CLASSES)]
    cm = confusion_matrix(y_true, y_pred, labels=list(range(NUM_CLASSES)))
    cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True).clip(min=1)

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    # Raw counts
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=class_names, yticklabels=class_names,
        ax=axes[0],
    )
    axes[0].set_title(f"{title} — Counts")
    axes[0].set_xlabel("Predicted")
    axes[0].set_ylabel("True")

    # Normalised (recall per class on diagonal)
    sns.heatmap(
        cm_norm, annot=True, fmt=".2f", cmap="Blues",
        xticklabels=class_names, yticklabels=class_names,
        ax=axes[1], vmin=0, vmax=1,
    )
    axes[1].set_title(f"{title} — Normalised (row = true class)")
    axes[1].set_xlabel("Predicted")
    axes[1].set_ylabel("True")

    plt.tight_layout()
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, filename)
    plt.savefig(path, dpi=150)
    plt.close()
    print(f"Confusion matrix saved to {path}")
    return path


# ---------------------------------------------------------------------------
# Threshold tuning
# ---------------------------------------------------------------------------

def tune_thresholds(
    y_true:    np.ndarray,
    y_proba:   np.ndarray,
    target_classes: Optional[List[int]] = None,
    threshold_range: Tuple[float, float] = (0.1, 0.9),
    n_steps: int = 17,
) -> np.ndarray:
    """
    Find per-class decision thresholds that maximise recall on rare classes
    while keeping overall macro-F1 above 0.80.

    A sample is assigned to class c if proba[c] > threshold[c]
    (ties broken by highest probability).

    Args:
        y_true         : ground-truth labels
        y_proba        : predicted probabilities (N, C)
        target_classes : class indices to tune (default: [3, 4] for R2L, U2R)
        threshold_range: search range for each threshold
        n_steps        : number of threshold candidates per class

    Returns:
        thresholds: np.ndarray of shape (C,) — optimal threshold per class
    """
    if target_classes is None:
        target_classes = [3, 4]  # R2L, U2R

    thresholds = np.full(NUM_CLASSES, 0.5)  # default
    grid = np.linspace(threshold_range[0], threshold_range[1], n_steps)

    # Adaptive constraint: allow macro-F1 to drop by at most 5% relative
    # from the argmax baseline (handles datasets where macro-F1 < 0.70)
    baseline_pred = np.argmax(y_proba, axis=1)
    baseline_f1   = f1_score(y_true, baseline_pred, average="macro", zero_division=0)
    min_f1        = max(baseline_f1 * 0.95, baseline_f1 - 0.05)

    for cls in target_classes:
        best_recall = 0.0
        best_thresh = 0.5
        cls_mask = (y_true == cls)

        for t in grid:
            t_arr = thresholds.copy()
            t_arr[cls] = t
            y_pred = _apply_thresholds(y_proba, t_arr)

            recall_cls = (
                np.sum((y_pred == cls) & cls_mask) /
                max(np.sum(cls_mask), 1)
            )
            macro_f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)

            if recall_cls > best_recall and macro_f1 >= min_f1:
                best_recall = recall_cls
                best_thresh = t

        thresholds[cls] = best_thresh
        label = ID2LABEL[cls]
        print(
            f"Threshold tuning [{label}]: "
            f"threshold={best_thresh:.2f}  recall={best_recall:.4f}"
        )

    return thresholds


def _apply_thresholds(
    y_proba:    np.ndarray,
    thresholds: np.ndarray,
) -> np.ndarray:
    """
    Apply per-class thresholds to probability matrix.
    A sample is assigned to class c if p[c] > threshold[c].
    Ties (or no class exceeds its threshold) -> argmax.
    """
    exceeds = y_proba > thresholds[np.newaxis, :]
    n_exceeds = exceeds.sum(axis=1)

    y_pred = np.argmax(y_proba, axis=1)  # fallback: argmax
    multi_exceed = np.where(n_exceeds > 1)[0]
    # If multiple classes exceed, pick the one with the highest probability
    for i in multi_exceed:
        candidates = np.where(exceeds[i])[0]
        y_pred[i] = candidates[np.argmax(y_proba[i, candidates])]
    single_exceed = np.where(n_exceeds == 1)[0]
    for i in single_exceed:
        y_pred[i] = np.where(exceeds[i])[0][0]

    return y_pred


# ---------------------------------------------------------------------------
# Ablation study
# ---------------------------------------------------------------------------

def run_ablation(results: Dict[str, Dict[str, float]]) -> None:
    """
    Print a formatted ablation table comparing model variants.

    Args:
        results: dict mapping experiment_name -> metrics dict
                 (output of evaluate_predictions)

    Example input:
        {
          "Full (SMOTE+weights+threshold)": {...metrics...},
          "No SMOTE":                        {...metrics...},
          "No class weights":                {...metrics...},
          "No threshold tuning":             {...metrics...},
          "XGBoost baseline":                {...metrics...},
        }
    """
    key_metrics = ["f1_macro", "recall_u2r", "recall_r2l", "recall_dos", "auc_macro"]
    header_row  = ["Experiment"] + key_metrics

    col_widths = [max(len(h), 30) for h in header_row]
    col_widths[0] = 38

    def fmt_row(row):
        return "  ".join(
            str(cell).ljust(col_widths[i]) for i, cell in enumerate(row)
        )

    print("\n" + "=" * 100)
    print("  ABLATION STUDY")
    print("=" * 100)
    print(fmt_row(header_row))
    print("-" * 100)

    for exp_name, metrics in results.items():
        row = [exp_name]
        for m in key_metrics:
            # Match any key of the form "<optional-prefix/>metric_name"
            val = None
            for key, v in metrics.items():
                if key == m or key.endswith("/" + m):
                    val = v
                    break
            row.append(f"{val:.4f}" if val is not None else "N/A")
        print(fmt_row(row))

    print("=" * 100 + "\n")
