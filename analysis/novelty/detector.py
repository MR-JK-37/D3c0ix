"""ML-based novelty detection over `SessionVector`s (PS03 item 6:
"identify unusual or previously unseen interaction patterns").

`NoveltyDetector` wraps `sklearn.ensemble.IsolationForest`. It never
touches a database directly in `fit`/`score` — those are pure functions
over `SessionVector`s passed in by the caller — matching the pure/DB-aware
split used throughout this package (`analysis.rules.engine` vs
`analysis.rules.session_window`, `analysis.behaviour.clustering`'s
`cluster_campaigns` vs `cluster_recent_sessions`).
`detect_novelty_for_recent_sessions()` is the DB-aware pipeline function.

**Baseline definition for P0**: self-supervised, not labelled. "Baseline"
means whatever session vectors have been computed so far from simulator/
decoy traffic (a mix of benign probing and known-attack simulator
traffic, per Phase 5's not-yet-built evaluation harness) — there is no
curated "known good" dataset. `IsolationForest` does not need labels; it
treats "common" feature combinations in the fitted set as normal and
flags outliers, so the baseline is simply "whatever has been observed and
classified so far."

**Anomaly-score convention**: `IsolationForest.score_samples()` returns
"the lower, the more abnormal" by sklearn's own documented convention (it
is the negative of the average path length, normalized). This module
negates that so `NoveltyResult.anomaly_score` is HIGHER = MORE ANOMALOUS
("higher = more anomalous" is the convention this module picks and
documents, matching the intuitive reading of "anomaly score"). Do not
confuse `anomaly_score` here with raw `score_samples()`/`decision_function()`
output, which use the opposite sign convention.

**Threshold calibration**: sklearn's own `contamination="auto"` offset
(the fixed `score_samples() == -0.5` crossing used by `decision_function`/
`predict`) is tuned for the "real-world data has a small, roughly known
fraction of outliers" case, and is poorly behaved at the small,
honeypot/simulator-scale `n_samples` this project actually has — in
testing against this project's own baseline construction, it flagged a
large fraction of ordinary in-baseline points as anomalous, which is a
known small-sample-size failure mode, not a bug in this module. Instead,
when no explicit `threshold` is given to `NoveltyDetector.__init__`, the
threshold is auto-calibrated during `fit()` directly from the fitted
baseline's own anomaly-score distribution: `mean + 3 * stddev` of the
baseline's own (negated) `score_samples()` output. This is a documented,
simple z-score-style calibration — not a formal statistical guarantee —
chosen because it is verifiably well-behaved on this project's baseline
(empirically near-zero false positive rate on the baseline set itself in
`tests/test_novelty.py`) while still flagging a clearly out-of-distribution
vector. Passing an explicit `threshold` bypasses auto-calibration entirely.

**`top_contributing_features` is a z-score approximation, NOT real
IsolationForest path-length attribution.** `IsolationForest` does not
expose a clean per-feature contribution the way SHAP/TreeExplainer does
for other tree ensembles. Implementing real per-feature isolation-path
attribution is out of scope for P0. Instead, this module compares the
scored vector's feature values against the fitted baseline's per-feature
mean/stddev and reports the top-3 features by `|z-score|`. This is an
honest, simple approximation of "what made this look unusual" — it is
correlated with, but not identical to, what actually drove the
IsolationForest's isolation path length for that sample.
"""

from __future__ import annotations

import time

import numpy as np
from pydantic import BaseModel
from sklearn.ensemble import IsolationForest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from analysis.behaviour.features import FEATURE_ORDER, SessionVector, session_vector
from analysis.rules.session_window import get_distinct_session_ids, get_session_events
from server.models import ClassificationRow

# Number of top contributing features to report (by |z-score|).
TOP_FEATURE_COUNT = 3

RANDOM_STATE = 42

# Multiplier used by the auto-calibrated threshold (see module docstring's
# "Threshold calibration" note): threshold = baseline_mean + K * baseline_stddev.
AUTO_THRESHOLD_STDDEV_MULTIPLIER = 3.0


class NoveltyResult(BaseModel):
    session_id: str
    anomaly_score: float
    is_novel: bool
    top_contributing_features: list[str]
    previously_unseen: bool


class NoveltyDetector:
    """Self-supervised novelty scorer over `SessionVector`s.

    Call `fit()` once with a baseline set of vectors, then `score()` any
    number of times (including on vectors the detector was not fit on).
    """

    def __init__(self, *, threshold: float | None = None) -> None:
        # None means "auto-calibrate from the baseline during fit()" —
        # see module docstring's "Threshold calibration" note. A given
        # float is used as-is and never overwritten by fit().
        self.threshold = threshold
        self._auto_threshold = threshold is None
        self._model: IsolationForest | None = None
        self._baseline_mean: np.ndarray | None = None
        self._baseline_stddev: np.ndarray | None = None

    def fit(self, vectors: list[SessionVector]) -> None:
        if len(vectors) < 2:
            raise ValueError("NoveltyDetector.fit requires at least 2 baseline vectors")

        matrix = np.stack([v.to_array() for v in vectors])
        self._model = IsolationForest(random_state=RANDOM_STATE)
        self._model.fit(matrix)

        self._baseline_mean = matrix.mean(axis=0)
        # Guard against a zero-variance feature producing a divide-by-zero
        # z-score: floor stddev at a small epsilon rather than 0.
        self._baseline_stddev = np.maximum(matrix.std(axis=0), 1e-9)

        if self._auto_threshold:
            baseline_scores = -self._model.score_samples(matrix)
            self.threshold = float(
                baseline_scores.mean()
                + AUTO_THRESHOLD_STDDEV_MULTIPLIER * baseline_scores.std()
            )

    def _top_contributing_features(self, vector: SessionVector) -> list[str]:
        assert self._baseline_mean is not None and self._baseline_stddev is not None
        z_scores = (vector.to_array() - self._baseline_mean) / self._baseline_stddev
        ranked_indices = np.argsort(-np.abs(z_scores))[:TOP_FEATURE_COUNT]
        return [FEATURE_ORDER[i] for i in ranked_indices]

    def score(self, vector: SessionVector, *, rule_matched: bool = True) -> NoveltyResult:
        """Score one session vector.

        `rule_matched` should be False when the caller knows this session
        had zero rule-engine matches (Phase 3's `abnormal_unknown`
        fallback) — combined with `is_novel`, that sets
        `previously_unseen=True`: PS03 item (6)'s explicit flag for "no
        rule explains this AND the ML model also finds it anomalous",
        distinct from (but consistent with) the rule engine's own
        catch-all category.
        """
        if self._model is None:
            raise RuntimeError("NoveltyDetector.score called before fit()")

        array = vector.to_array().reshape(1, -1)
        raw_score = float(self._model.score_samples(array)[0])
        anomaly_score = -raw_score  # see module docstring: higher = more anomalous
        is_novel = anomaly_score > self.threshold

        return NoveltyResult(
            session_id="",
            anomaly_score=anomaly_score,
            is_novel=is_novel,
            top_contributing_features=self._top_contributing_features(vector),
            previously_unseen=is_novel and not rule_matched,
        )


async def detect_novelty_for_recent_sessions(
    session_factory: async_sessionmaker,
    since_ts_ns: int | None = None,
    *,
    threshold: float | None = None,
) -> int:
    """Fit a `NoveltyDetector` on every session's vector in scope, score
    each one, and persist the result into `ClassificationRow.novelty`
    (JSONB column added by this phase's migration) for every session that
    already has a `ClassificationRow` (i.e. has been through Phase 3's
    `classify_recent_sessions`); sessions without a classification yet are
    skipped (nothing to attach novelty to), matching the behaviour of
    attaching novelty as an enrichment of classification, not a
    replacement for it.

    Returns the number of sessions scored and persisted.
    """
    async with session_factory() as db_session:
        session_ids = await get_distinct_session_ids(db_session, since_ts_ns=since_ts_ns)

    vectors: dict[str, SessionVector] = {}
    for session_id in session_ids:
        async with session_factory() as db_session:
            events = await get_session_events(db_session, session_id)
        if not events:
            continue
        vectors[session_id] = session_vector(events)

    if len(vectors) < 2:
        return 0

    detector = NoveltyDetector(threshold=threshold)
    detector.fit(list(vectors.values()))

    scored_count = 0
    now_ns = time.time_ns()

    async with session_factory() as db_session:
        async with db_session.begin():
            rows = await db_session.execute(
                select(ClassificationRow).where(
                    ClassificationRow.session_id.in_(list(vectors.keys()))
                )
            )
            classification_by_session = {row.session_id: row for row in rows.scalars().all()}

            for session_id, vector in vectors.items():
                classification_row = classification_by_session.get(session_id)
                if classification_row is None:
                    continue

                rule_matched = classification_row.attack_type != "abnormal_unknown"
                result = detector.score(vector, rule_matched=rule_matched)

                classification_row.novelty = {
                    "anomaly_score": result.anomaly_score,
                    "is_novel": result.is_novel,
                    "previously_unseen": result.previously_unseen,
                    "top_contributing_features": result.top_contributing_features,
                    "scored_ts_ns": now_ns,
                }
                scored_count += 1

    return scored_count
