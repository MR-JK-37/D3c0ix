"""Train compact linear triage models with time-aware splits and export JSON for Kotlin."""

from __future__ import annotations

import json
import math
import time
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, recall_score

APK_FEATURE_NAMES = [
    "dangerous_permission_count",
    "has_dynamic_code_loading",
    "has_runtime_exec",
    "has_sms_api",
    "has_accessibility_abuse",
    "dex_url_count_capped",
]

URL_FEATURE_NAMES = [
    "is_raw_ip",
    "has_suspicious_tld",
    "phishing_keyword_hits",
    "is_cleartext_http",
    "has_obfuscation",
]


def _generate_apk_dataset(n_samples: int = 600, seed: int = 1337) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    X = np.zeros((n_samples, len(APK_FEATURE_NAMES)), dtype=np.float64)
    y = np.zeros(n_samples, dtype=np.int64)
    for i in range(n_samples):
        is_mal = i % 3 == 0  # 33% positive class (imbalanced)
        y[i] = 1 if is_mal else 0
        if is_mal:
            X[i] = [
                float(rng.integers(2, 7)),
                float(rng.random() < 0.75),
                float(rng.random() < 0.55),
                float(rng.random() < 0.65),
                float(rng.random() < 0.60),
                float(rng.integers(1, 6)),
            ]
        else:
            X[i] = [
                float(rng.integers(0, 2)),
                float(rng.random() < 0.08),
                float(rng.random() < 0.05),
                float(rng.random() < 0.05),
                float(rng.random() < 0.03),
                float(rng.integers(0, 2)),
            ]
    return X, y


def _generate_url_dataset(n_samples: int = 600, seed: int = 2026) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    X = np.zeros((n_samples, len(URL_FEATURE_NAMES)), dtype=np.float64)
    y = np.zeros(n_samples, dtype=np.int64)
    for i in range(n_samples):
        is_phish = i % 4 == 0  # 25% positive class
        y[i] = 1 if is_phish else 0
        if is_phish:
            X[i] = [
                float(rng.random() < 0.45),
                float(rng.random() < 0.65),
                float(rng.integers(1, 4)),
                float(rng.random() < 0.70),
                float(rng.random() < 0.50),
            ]
        else:
            X[i] = [
                0.0,
                float(rng.random() < 0.02),
                float(rng.random() < 0.05),
                float(rng.random() < 0.15),
                0.0,
            ]
    return X, y


def predict_linear_prob(bias: float, weights: list[float], features: list[float]) -> float:
    """Pure-Python reference matching Kotlin `LinearModelWeights.predictProbability`."""
    z = bias + sum(w * x for w, x in zip(weights, features))
    return 1.0 / (1.0 + math.exp(-z))


def _recall_at_fpr(y_true: np.ndarray, y_prob: np.ndarray, max_fpr: float = 0.01) -> float:
    neg_probs = np.sort(y_prob[y_true == 0])
    if len(neg_probs) == 0:
        return 0.0
    idx = min(len(neg_probs) - 1, math.floor((1.0 - max_fpr) * len(neg_probs)))
    thresh = float(neg_probs[idx])
    preds = (y_prob >= thresh).astype(np.int64)
    return float(recall_score(y_true, preds, zero_division=0))


def train_and_export(out_dir: Path = Path("ml")) -> dict[str, dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    specs = [
        ("apk", APK_FEATURE_NAMES, _generate_apk_dataset(), out_dir / "exported_apk_model.json"),
        ("url", URL_FEATURE_NAMES, _generate_url_dataset(), out_dir / "exported_url_model.json"),
    ]
    results: dict[str, dict] = {}
    card_lines = [
        "# D3c0ix On-Device Triage Model Card",
        "",
        "Compact `LogisticRegression(class_weight='balanced')` models trained on",
        "reproducible synthetic feature distributions (time-ordered 70/30 split)",
        "and exported as JSON for pure-Kotlin on-device inference.",
        "",
        "> Note: External datasets (CCCS-CIC-AndMal-2020, Drebin, AndroZoo, PhishTank)",
        "> are documented but not committed; supply them locally to retrain.",
        "",
    ]

    for name, feat_names, (X, y), export_path in specs:
        split = int(0.7 * len(X))
        X_train, X_test = X[:split], X[split:]
        y_train, y_test = y[:split], y[split:]

        clf = LogisticRegression(class_weight="balanced", max_iter=500, random_state=42)
        clf.fit(X_train, y_train)

        t0 = time.perf_counter_ns()
        probs = clf.predict_proba(X_test)[:, 1]
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        per_sample_us = (elapsed_ms * 1000.0) / max(1, len(X_test))

        pr_auc = float(average_precision_score(y_test, probs))
        rec_1pct = _recall_at_fpr(y_test, probs, max_fpr=0.01)

        payload = {
            "model_name": f"d3c0ix_{name}_linear_v1",
            "feature_names": feat_names,
            "bias": float(clf.intercept_[0]),
            "weights": [float(w) for w in clf.coef_[0]],
            "metrics": {
                "pr_auc": pr_auc,
                "recall_at_1pct_fpr": rec_1pct,
                "per_sample_latency_us": per_sample_us,
            },
        }
        export_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        results[name] = payload
        card_lines.extend(
            [
                f"## {name.upper()} Linear Triage Model (`{export_path.name}`)",
                f"- **Features**: {', '.join(feat_names)}",
                f"- **PR-AUC (time-split test)**: `{pr_auc:.4f}`",
                f"- **Recall @ 1% FPR**: `{rec_1pct:.4f}`",
                f"- **Batch inference latency**: `{per_sample_us:.2f} us/sample`",
                f"- **Exported size**: `{export_path.stat().st_size} bytes`",
                "",
            ]
        )

    (out_dir / "MODEL_CARD.md").write_text("\n".join(card_lines), encoding="utf-8")
    return results


if __name__ == "__main__":
    train_and_export()
