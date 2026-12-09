"""Pure unit tests for `analysis.risk.scoring.risk_score`. No DB access —
hand-built `Classification` + `SessionVector` + `NoveltyResult` combos
with known expected score ranges/bands.
"""

from __future__ import annotations

import pytest

from analysis.classification.classifier import Classification
from analysis.behaviour.features import SessionVector
from analysis.novelty.detector import NoveltyResult
from analysis.risk.scoring import risk_score


def make_vector(event_count: float = 5.0) -> SessionVector:
    return SessionVector(
        request_rate=1.0,
        mean_inter_arrival_ms=500.0,
        stddev_inter_arrival_ms=50.0,
        path_entropy=1.0,
        error_ratio=0.0,
        unique_endpoints=2.0,
        payload_size_mean=10.0,
        payload_size_stddev=1.0,
        timing_regularity=0.1,
        event_count=event_count,
    )


def make_novelty(anomaly_score: float, previously_unseen: bool = False) -> NoveltyResult:
    return NoveltyResult(
        session_id="sess",
        anomaly_score=anomaly_score,
        is_novel=anomaly_score > 0.0,
        top_contributing_features=["request_rate"] if anomaly_score > 0 else [],
        previously_unseen=previously_unseen,
    )


def test_critical_rule_match_with_high_novelty_lands_in_critical_band() -> None:
    classification = Classification(
        session_id="sess-critical",
        attack_category="injection",
        confidence=1.0,
        matched_rule_ids=["injection"],
        evaluated_at_ts_ns=0,
    )
    vector = make_vector(event_count=10.0)
    novelty = make_novelty(anomaly_score=0.6)

    result = risk_score("sess-critical", classification, vector, novelty)

    assert result.band == "critical"
    assert result.score >= 75.0
    # Rule-severity contribution (90) dominates novelty (20) -> ranked first.
    assert "injection" in result.top_contributors[0]


def test_no_rule_matches_and_low_novelty_lands_in_low_band() -> None:
    classification = Classification(
        session_id="sess-low",
        attack_category="abnormal_unknown",
        confidence=0.3,
        matched_rule_ids=[],
        evaluated_at_ts_ns=0,
    )
    vector = make_vector(event_count=2.0)
    novelty = make_novelty(anomaly_score=0.0)

    result = risk_score("sess-low", classification, vector, novelty)

    assert result.band == "low"
    assert result.score < 25.0


def test_top_contributors_ranked_by_actual_weighted_contribution() -> None:
    # A session with a low-severity rule match but very high novelty:
    # novelty's weighted contribution should outrank the rule severity's.
    classification = Classification(
        session_id="sess-mixed",
        attack_category="scanning_recon",
        confidence=0.6,
        matched_rule_ids=["scanning_recon"],
        evaluated_at_ts_ns=0,
    )
    vector = make_vector(event_count=1.0)
    novelty = make_novelty(anomaly_score=0.6)

    result = risk_score("sess-mixed", classification, vector, novelty)

    # scanning_recon severity base = 30 (medium); novelty contribution = 20 (max weight).
    # 30 still beats 20, so rule stays first here — but prove ranking is by
    # value, not declaration order, by checking novelty outranks the
    # near-zero repetition/breadth contributions.
    assert result.top_contributors[0].startswith("scanning_recon")
    assert any("novelty anomaly score" in c for c in result.top_contributors)
    novelty_index = next(
        i for i, c in enumerate(result.top_contributors) if "novelty anomaly score" in c
    )
    repetition_contributors = [c for c in result.top_contributors if "events in session" in c]
    if repetition_contributors:
        repetition_index = result.top_contributors.index(repetition_contributors[0])
        assert novelty_index < repetition_index


def test_score_is_clamped_to_0_100_range() -> None:
    classification = Classification(
        session_id="sess-max",
        attack_category="honeytoken_interaction",
        confidence=1.0,
        matched_rule_ids=["honeytoken_interaction", "injection", "brute_force", "scanning_recon"],
        evaluated_at_ts_ns=0,
    )
    vector = make_vector(event_count=1000.0)
    novelty = make_novelty(anomaly_score=0.6)

    result = risk_score("sess-max", classification, vector, novelty)

    assert 0.0 <= result.score <= 100.0
    assert result.band == "critical"
