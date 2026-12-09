"""Pure unit tests for `analysis.novelty.detector.NoveltyDetector`. No DB
access — fits on a synthetic baseline, scores an in-distribution and a
clearly out-of-distribution vector.
"""

from __future__ import annotations

import random

from analysis.behaviour.features import SessionVector
from analysis.novelty.detector import NoveltyDetector

_RNG = random.Random(7)


def make_normal_vector(i: int) -> SessionVector:
    # Small, continuous, bounded jitter around a "typical" benign-browsing
    # session (a seeded RNG, not a short modulo cycle, so the baseline
    # doesn't collapse onto a handful of duplicate points — IsolationForest
    # behaves poorly on near-duplicate small-n baselines).
    del i  # unused; kept for call-site symmetry/readability
    return SessionVector(
        request_rate=1.0 + _RNG.uniform(-0.1, 0.1),
        mean_inter_arrival_ms=800.0 + _RNG.uniform(-50, 50),
        stddev_inter_arrival_ms=50.0 + _RNG.uniform(-10, 10),
        path_entropy=1.0 + _RNG.uniform(-0.2, 0.2),
        error_ratio=0.0,
        unique_endpoints=2.0 + _RNG.uniform(-0.5, 0.5),
        payload_size_mean=10.0 + _RNG.uniform(-2, 2),
        payload_size_stddev=1.0 + _RNG.uniform(-0.3, 0.3),
        timing_regularity=0.1 + _RNG.uniform(-0.02, 0.02),
        event_count=5.0 + _RNG.uniform(-1, 1),
    )


def test_novelty_detector_flags_out_of_distribution_vector_but_not_in_distribution() -> None:
    baseline = [make_normal_vector(i) for i in range(30)]

    detector = NoveltyDetector()
    detector.fit(baseline)

    in_distribution = make_normal_vector(0)
    out_of_distribution = SessionVector(
        request_rate=5000.0,
        mean_inter_arrival_ms=1.0,
        stddev_inter_arrival_ms=0.1,
        path_entropy=10.0,
        error_ratio=1.0,
        unique_endpoints=500.0,
        payload_size_mean=5000.0,
        payload_size_stddev=2000.0,
        timing_regularity=50.0,
        event_count=10000.0,
    )

    normal_result = detector.score(in_distribution)
    novel_result = detector.score(out_of_distribution)

    assert normal_result.is_novel is False
    assert novel_result.is_novel is True
    assert novel_result.anomaly_score > normal_result.anomaly_score
    assert len(novel_result.top_contributing_features) > 0
    assert len(novel_result.top_contributing_features) <= 3


def test_novelty_detector_previously_unseen_requires_both_novel_and_unmatched() -> None:
    baseline = [make_normal_vector(i) for i in range(30)]
    detector = NoveltyDetector()
    detector.fit(baseline)

    out_of_distribution = SessionVector(
        request_rate=5000.0,
        mean_inter_arrival_ms=1.0,
        stddev_inter_arrival_ms=0.1,
        path_entropy=10.0,
        error_ratio=1.0,
        unique_endpoints=500.0,
        payload_size_mean=5000.0,
        payload_size_stddev=2000.0,
        timing_regularity=50.0,
        event_count=10000.0,
    )

    # Novel but a rule DID match -> not "previously unseen".
    matched_result = detector.score(out_of_distribution, rule_matched=True)
    assert matched_result.is_novel is True
    assert matched_result.previously_unseen is False

    # Novel AND no rule matched -> "previously unseen".
    unmatched_result = detector.score(out_of_distribution, rule_matched=False)
    assert unmatched_result.is_novel is True
    assert unmatched_result.previously_unseen is True


def test_fit_requires_at_least_two_vectors() -> None:
    detector = NoveltyDetector()
    try:
        detector.fit([make_normal_vector(0)])
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_score_before_fit_raises() -> None:
    detector = NoveltyDetector()
    try:
        detector.score(make_normal_vector(0))
        raised = False
    except RuntimeError:
        raised = True
    assert raised
