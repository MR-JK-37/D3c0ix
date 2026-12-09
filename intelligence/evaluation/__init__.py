"""Evaluation metrics harness for PAVE-16 (detection, classification, FPR, latency)."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Sequence
import numpy as np
from intelligence.behavioural import extract_session_features
from intelligence.classification import classify_session
from shared.schemas import AttackCategory, InteractionEvent


@dataclass
class LabelledSession:
    session_id: str
    events: Sequence[InteractionEvent]
    expected_category: AttackCategory
    is_malicious: bool


def evaluate_detection_suite(dataset: Sequence[LabelledSession]) -> dict:
    """Run repeatable detection & classification benchmark on labelled sessions."""
    tp = fp = tn = fn = 0
    correct_cat = 0
    latencies_ms: list[float] = []
    confusion: dict[str, dict[str, int]] = {}

    for item in dataset:
        t0 = time.perf_counter()
        feats = extract_session_features(item.events)
        cls = classify_session(feats)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        predicted_malicious = cls.category != AttackCategory.BENIGN and len(feats.signals) > 0
        if item.is_malicious and predicted_malicious:
            tp += 1
        elif item.is_malicious and not predicted_malicious:
            fn += 1
        elif not item.is_malicious and predicted_malicious:
            fp += 1
        else:
            tn += 1

        if cls.category == item.expected_category:
            correct_cat += 1

        exp_k = item.expected_category.value
        pred_k = cls.category.value
        confusion.setdefault(exp_k, {})
        confusion[exp_k][pred_k] = confusion[exp_k].get(pred_k, 0) + 1

    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = (2 * precision * recall) / max(precision + recall, 1e-9)
    fpr = fp / max(fp + tn, 1)

    arr = np.array(latencies_ms) if latencies_ms else np.array([0.0])
    return {
        "total_sessions": len(dataset),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "detection_rate": round(recall, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "category_accuracy": round(correct_cat / max(len(dataset), 1), 4),
        "latency_ms": {
            "mean": round(float(arr.mean()), 4),
            "p50": round(float(np.percentile(arr, 50)), 4),
            "p95": round(float(np.percentile(arr, 95)), 4),
            "p99": round(float(np.percentile(arr, 99)), 4),
        },
        "confusion_matrix": confusion,
    }

