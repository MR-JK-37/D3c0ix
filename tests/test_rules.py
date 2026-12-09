"""Regression suite for the Phase 3 rule corpus: one positive + one
negative fixture per rule in analysis/rules/corpus/, built and evaluated
directly against a real `RuleEngine` (pure unit tests, no DB/Redis).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from analysis.rules.engine import RuleEngine, RuleMatch
from shared.events import Event, hash_payload

CORPUS_DIR = Path(__file__).resolve().parent.parent / "analysis" / "rules" / "corpus"

BASE_TS_NS = 1_700_000_000_000_000_000
SECOND_NS = 1_000_000_000


@pytest.fixture(scope="module")
def engine() -> RuleEngine:
    return RuleEngine.load_from_directory(CORPUS_DIR)


def make_event(
    *,
    session_id: str = "sess-1",
    offset_seconds: float = 0.0,
    service: str = "portal",
    action: str = "login_attempt",
    target: str = "/login",
    payload_preview: str = "",
    payload_hash: str = "",
    labels: dict[str, str] | None = None,
    features: dict | None = None,
) -> Event:
    return Event(
        session_id=session_id,
        source="198.51.100.10",
        service=service,
        action=action,
        target=target,
        payload_hash=payload_hash,
        payload_preview=payload_preview,
        features=features or {},
        labels=labels or {},
        ts_ns=BASE_TS_NS + int(offset_seconds * SECOND_NS),
    )


def find_match(matches: list[RuleMatch], rule_id: str) -> RuleMatch | None:
    for match in matches:
        if match.rule_id == rule_id:
            return match
    return None


# --- brute_force -------------------------------------------------------


def test_brute_force_positive_fires_on_5_failed_attempts_same_session(engine: RuleEngine) -> None:
    events = [
        make_event(offset_seconds=i * 5, payload_hash=hash_payload("user=admin&pass=wrong"))
        for i in range(5)
    ]
    matches = engine.evaluate_event(events[-1], events)

    match = find_match(matches, "brute_force")
    assert match is not None
    assert match.severity == "high"
    assert match.attack_category == "brute_force"


def test_brute_force_negative_does_not_fire_on_4_failed_attempts(engine: RuleEngine) -> None:
    events = [
        make_event(offset_seconds=i * 5, payload_hash=hash_payload("user=admin&pass=wrong"))
        for i in range(4)
    ]
    matches = engine.evaluate_event(events[-1], events)

    assert find_match(matches, "brute_force") is None
    assert matches == []


# --- credential_stuffing -------------------------------------------------


def test_credential_stuffing_positive_fires_on_5_distinct_credential_pairs(
    engine: RuleEngine,
) -> None:
    events = [
        make_event(offset_seconds=i * 5, payload_hash=hash_payload(f"user=u{i}&pass=p{i}"))
        for i in range(5)
    ]
    matches = engine.evaluate_event(events[-1], events)

    match = find_match(matches, "credential_stuffing")
    assert match is not None
    assert match.severity == "high"
    assert match.attack_category == "credential_stuffing"


def test_credential_stuffing_negative_does_not_fire_on_4_distinct_credential_pairs(
    engine: RuleEngine,
) -> None:
    events = [
        make_event(offset_seconds=i * 5, payload_hash=hash_payload(f"user=u{i}&pass=p{i}"))
        for i in range(4)
    ]
    matches = engine.evaluate_event(events[-1], events)

    assert find_match(matches, "credential_stuffing") is None
    assert matches == []


# --- scanning_recon -------------------------------------------------------


def test_scanning_recon_positive_fires_on_10_distinct_targets(engine: RuleEngine) -> None:
    events = [
        make_event(
            offset_seconds=i * 1,
            service="tcp_catchall",
            action="connect",
            target=f"/path/{i}",
        )
        for i in range(10)
    ]
    matches = engine.evaluate_event(events[-1], events)

    match = find_match(matches, "scanning_recon")
    assert match is not None
    assert match.severity == "medium"
    assert match.attack_category == "scanning_recon"


def test_scanning_recon_negative_does_not_fire_on_9_distinct_targets(engine: RuleEngine) -> None:
    events = [
        make_event(
            offset_seconds=i * 1,
            service="tcp_catchall",
            action="connect",
            target=f"/path/{i}",
        )
        for i in range(9)
    ]
    matches = engine.evaluate_event(events[-1], events)

    assert find_match(matches, "scanning_recon") is None
    assert matches == []


# --- injection -------------------------------------------------------------


def test_injection_positive_fires_on_union_select_payload(engine: RuleEngine) -> None:
    event = make_event(
        service="api",
        action="api_call",
        target="/search",
        payload_preview="q=' UNION SELECT username,password FROM users--",
    )
    matches = engine.evaluate_event(event, [event])

    match = find_match(matches, "injection")
    assert match is not None
    assert match.severity == "critical"
    assert match.attack_category == "injection"


def test_injection_negative_does_not_fire_on_benign_payload(engine: RuleEngine) -> None:
    event = make_event(
        service="api",
        action="api_call",
        target="/search",
        payload_preview="q=laptop+bags",
    )
    matches = engine.evaluate_event(event, [event])

    assert find_match(matches, "injection") is None
    assert matches == []


# --- abnormal_request_rate -------------------------------------------------


def test_abnormal_request_rate_positive_fires_on_20_events_in_10s(engine: RuleEngine) -> None:
    events = [
        make_event(
            offset_seconds=i * 0.4,
            service="api",
            action="api_read",
            target="/api/users",
        )
        for i in range(20)
    ]
    matches = engine.evaluate_event(events[-1], events)

    match = find_match(matches, "abnormal_request_rate")
    assert match is not None
    assert match.severity == "medium"
    assert match.attack_category == "abnormal_request_rate"


def test_abnormal_request_rate_negative_does_not_fire_on_19_events_in_10s(
    engine: RuleEngine,
) -> None:
    events = [
        make_event(
            offset_seconds=i * 0.4,
            service="api",
            action="api_read",
            target="/api/users",
        )
        for i in range(19)
    ]
    matches = engine.evaluate_event(events[-1], events)

    assert find_match(matches, "abnormal_request_rate") is None
    assert matches == []


# --- honeytoken_interaction --------------------------------------------------


def test_honeytoken_interaction_positive_fires_when_honeytoken_used(engine: RuleEngine) -> None:
    event = make_event(labels={"honeytoken_used": "true"})
    matches = engine.evaluate_event(event, [event])

    match = find_match(matches, "honeytoken_interaction")
    assert match is not None
    assert match.severity == "critical"
    assert match.attack_category == "honeytoken_interaction"


def test_honeytoken_interaction_negative_does_not_fire_without_honeytoken(
    engine: RuleEngine,
) -> None:
    event = make_event(labels={})
    matches = engine.evaluate_event(event, [event])

    assert find_match(matches, "honeytoken_interaction") is None
    assert matches == []
