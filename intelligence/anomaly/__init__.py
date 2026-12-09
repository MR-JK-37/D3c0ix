"""Novelty & previously unseen pattern detection (PAVE-06).

Uses scikit-learn IsolationForest when available, with a pure-NumPy robust MAD/z-score
outlier fallback so novelty detection works deterministically with zero external bottlenecks.
"""
from __future__ import annotations

from dataclasses import dataclass
import numpy as np
from intelligence.behavioural import SessionFeatures

try:
    from sklearn.ensemble import IsolationForest  # type: ignore
    HAS_SKLEARN = True
except ImportError:
    IsolationForest = None
    HAS_SKLEARN = False

FEATURE_NAMES = [
    "event_count",
    "duration_seconds",
    "request_frequency",
    "auth_failures",
    "username_diversity",
    "endpoint_diversity",
    "method_diversity",
    "command_count",
    "payload_count",
    "error_response_count",
    "repeated_request_ratio",
    "exploit_hits",
]


@dataclass
class NoveltyAssessment:
    novelty_score: float
    is_novel: bool
    confidence: float
    feature_explanations: list[str]
    analyst_review_state: str  # "pending_review" | "not_required"


class NoveltyDetector:
    """Unsupervised Isolation Forest / Robust Statistical Outlier detector."""

    def __init__(self) -> None:
        rng = np.random.default_rng(42)
        baseline = np.column_stack([
            rng.integers(1, 5, size=60),
            rng.uniform(0.1, 10.0, size=60),
            rng.uniform(0.1, 1.5, size=60),
            rng.integers(0, 2, size=60),
            rng.integers(0, 2, size=60),
            rng.integers(1, 4, size=60),
            rng.integers(1, 2, size=60),
            np.zeros(60),
            np.zeros(60),
            rng.integers(0, 2, size=60),
            rng.uniform(0.0, 0.3, size=60),
            np.zeros(60),
        ])
        self._baseline = baseline
        self._means = baseline.mean(axis=0)
        self._stds = np.maximum(baseline.std(axis=0), 0.5)
        self._model = IsolationForest(contamination=0.08, random_state=42, n_estimators=50) if HAS_SKLEARN else None
        if self._model is not None:
            self._model.fit(baseline)

    def fit_baseline(self, vectors: list[list[float]]) -> None:
        if len(vectors) < 20:
            return
        arr = np.array(vectors, dtype=float)
        self._baseline = arr
        self._means = arr.mean(axis=0)
        self._stds = np.maximum(arr.std(axis=0), 0.5)
        if self._model is not None:
            self._model.fit(arr)

    def score(self, features: SessionFeatures) -> NoveltyAssessment:
        vec = np.array([features.to_vector()], dtype=float)
        z_scores = (vec[0] - self._means) / self._stds

        if self._model is not None:
            raw = float(self._model.decision_function(vec)[0])
            novelty = float(np.clip(0.5 - raw * 1.8, 0.0, 1.0))
        else:
            # Pure-NumPy L2-norm z-score novelty mapping
            max_z = float(np.max(np.abs(z_scores)))
            novelty = float(np.clip(1.0 - np.exp(-max(0.0, max_z - 1.5) / 3.0), 0.0, 1.0))

        explanations: list[str] = []
        for idx, z in enumerate(z_scores):
            if z >= 2.5:
                explanations.append(
                    f"{FEATURE_NAMES[idx]}={vec[0][idx]:.2f} exceeds baseline mean {self._means[idx]:.2f} (z={z:.1f})"
                )

        is_novel = novelty >= 0.65 and len(explanations) >= 1
        return NoveltyAssessment(
            novelty_score=round(novelty, 3),
            is_novel=is_novel,
            confidence=round(min(0.95, 0.5 + 0.1 * len(explanations)), 3) if is_novel else 0.75,
            feature_explanations=explanations,
            analyst_review_state="pending_review" if is_novel else "not_required",
        )


novelty_detector = NoveltyDetector()
