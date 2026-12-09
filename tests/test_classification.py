"""Unit tests for `classify_session`'s priority/fallback/confidence logic
(pure, no DB), plus one real-Postgres integration test for
`classify_recent_sessions` (same pattern as Phase 1/2 tests).
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from analysis.classification.classifier import classify_session
from analysis.classification.pipeline import classify_recent_sessions
from analysis.rules.engine import RuleMatch
from server.models import ClassificationRow, EventRow
from shared.events import Event


def make_match(rule_id: str, severity: str, attack_category: str) -> RuleMatch:
    return RuleMatch(
        rule_id=rule_id,
        severity=severity,
        attack_category=attack_category,
        attck_mobile_techniques=["T0000"],
        evidence={},
    )


# --- pure unit tests ---------------------------------------------------


def test_classify_session_falls_back_to_abnormal_unknown_with_no_matches() -> None:
    classification = classify_session("sess-1", [])

    assert classification.attack_category == "abnormal_unknown"
    assert classification.confidence == 0.3
    assert classification.matched_rule_ids == []


def test_classify_session_picks_highest_severity_category() -> None:
    matches = [
        make_match("scanning_recon", "medium", "scanning_recon"),
        make_match("brute_force", "high", "brute_force"),
    ]
    classification = classify_session("sess-2", matches)

    assert classification.attack_category == "brute_force"
    assert set(classification.matched_rule_ids) == {"scanning_recon", "brute_force"}


def test_classify_session_breaks_ties_by_category_priority() -> None:
    # honeytoken_interaction and injection are both "critical"; priority
    # order puts honeytoken_interaction first.
    matches = [
        make_match("injection", "critical", "injection"),
        make_match("honeytoken_interaction", "critical", "honeytoken_interaction"),
    ]
    classification = classify_session("sess-3", matches)

    assert classification.attack_category == "honeytoken_interaction"


def test_classify_session_confidence_scales_with_match_count_and_caps_at_1() -> None:
    one_match = classify_session("sess-4", [make_match("r1", "low", "scanning_recon")])
    assert one_match.confidence == pytest.approx(0.6)

    many_matches = classify_session(
        "sess-5", [make_match(f"r{i}", "low", "scanning_recon") for i in range(10)]
    )
    assert many_matches.confidence == 1.0


# --- real Postgres integration test -------------------------------------


@pytest.mark.asyncio
async def test_classify_recent_sessions_persists_real_classification_row(
    db_session_factory,
) -> None:
    session_id = str(uuid.uuid4())
    base_ts_ns = 1_700_000_000_000_000_000

    async with db_session_factory() as db_session:
        async with db_session.begin():
            for i in range(5):
                event = Event(
                    session_id=session_id,
                    source="198.51.100.77",
                    service="portal",
                    action="login_attempt",
                    target="/login",
                    payload_hash="hash-same-credentials",
                    payload_preview="",
                    features={},
                    labels={},
                    ts_ns=base_ts_ns + i * 5_000_000_000,
                )
                db_session.add(
                    EventRow(
                        event_id=event.event_id,
                        schema_version=event.schema_version,
                        ts_ns=event.ts_ns,
                        session_id=event.session_id,
                        source=event.source,
                        service=event.service,
                        action=event.action,
                        target=event.target,
                        payload_hash=event.payload_hash,
                        payload_preview=event.payload_preview,
                        features=event.features,
                        labels=event.labels,
                        ingest_latency_ms=0.0,
                    )
                )

    classified_count = await classify_recent_sessions(db_session_factory)
    assert classified_count >= 1

    async with db_session_factory() as db_session:
        row = await db_session.scalar(
            select(ClassificationRow).where(ClassificationRow.session_id == session_id)
        )

    assert row is not None
    assert row.attack_type == "brute_force"
    assert row.confidence > 0.3
    assert "brute_force" in row.rule_hits["matched_rule_ids"]
    assert row.model_version == "rule-engine-v1"
