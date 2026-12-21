"""Evaluation metrics calculation and validation utilities for AEGIS detection models."""

from typing import Any, Dict, List, Optional
import numpy as np
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from aegis.config.logging import get_logger

logger = get_logger("detection.metrics")


def evaluate_supervised_classifier(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Calculate empirical evaluation metrics for multi-class supervised attack classification.

    Returns:
        Dictionary containing precision, recall, f1, confusion matrix, and false-positive rate.
    """
    if labels is None:
        labels = sorted(list(np.unique(np.concatenate([y_true, y_pred]))))

    # Multi-class macro & weighted scores
    prec_macro = float(precision_score(y_true, y_pred, labels=labels, average="macro", zero_division=0))
    rec_macro = float(recall_score(y_true, y_pred, labels=labels, average="macro", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0))

    prec_weighted = float(precision_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0))
    rec_weighted = float(recall_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0))

    cm = confusion_matrix(y_true, y_pred, labels=labels)

    # Calculate False Positive Rate for benign class (predicting attack when actual is BENIGN)
    benign_idx = labels.index("BENIGN") if "BENIGN" in labels else 0
    total_benign = int(np.sum(cm[benign_idx, :]))
    true_benign = int(cm[benign_idx, benign_idx])
    false_positives = total_benign - true_benign
    benign_fpr = float(false_positives / total_benign) if total_benign > 0 else 0.0

    # Per-class metrics
    class_metrics = {}
    report = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)
    for lbl in labels:
        if lbl in report:
            class_metrics[lbl] = {
                "precision": float(report[lbl]["precision"]),
                "recall": float(report[lbl]["recall"]),
                "f1_score": float(report[lbl]["f1-score"]),
                "support": int(report[lbl]["support"]),
            }

    results = {
        "precision_macro": prec_macro,
        "recall_macro": rec_macro,
        "f1_macro": f1_macro,
        "precision_weighted": prec_weighted,
        "recall_weighted": rec_weighted,
        "f1_weighted": f1_weighted,
        "benign_false_positive_rate": benign_fpr,
        "confusion_matrix": cm.tolist(),
        "labels": labels,
        "class_metrics": class_metrics,
    }

    logger.info(
        f"Supervised Evaluation: F1 (Macro)={f1_macro:.4f}, "
        f"F1 (Weighted)={f1_weighted:.4f}, Benign FPR={benign_fpr:.4f}"
    )
    return results


def evaluate_anomaly_detector(
    y_true_binary: np.ndarray,
    anomaly_scores: np.ndarray,
    threshold: float,
) -> Dict[str, Any]:
    """Calculate empirical evaluation metrics for anomaly detection.

    Args:
        y_true_binary: 0 for Benign, 1 for Anomalous / Attack
        anomaly_scores: Continuous anomaly scores between 0.0 and 1.0
        threshold: Operating decision threshold
    """
    y_pred_binary = (anomaly_scores >= threshold).astype(int)

    prec = float(precision_score(y_true_binary, y_pred_binary, zero_division=0))
    rec = float(recall_score(y_true_binary, y_pred_binary, zero_division=0))
    f1 = float(f1_score(y_true_binary, y_pred_binary, zero_division=0))

    try:
        auc = float(roc_auc_score(y_true_binary, anomaly_scores))
    except Exception:
        auc = 0.0

    cm = confusion_matrix(y_true_binary, y_pred_binary, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel() if cm.shape == (2, 2) else (0, 0, 0, 0)
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    results = {
        "precision": prec,
        "recall": rec,
        "f1_score": f1,
        "roc_auc": auc,
        "false_positive_rate": fpr,
        "threshold": float(threshold),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }

    logger.info(
        f"Anomaly Evaluation at threshold {threshold:.3f}: "
        f"F1={f1:.4f}, Precision={prec:.4f}, Recall={rec:.4f}, FPR={fpr:.4f}, AUC={auc:.4f}"
    )
    return results
