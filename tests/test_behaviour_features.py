"""Pure unit tests for `analysis.behaviour.features.session_vector` against
hand-computed expected values. No DB/Redis access."""

from __future__ import annotations

import math

import pytest

from analysis.behaviour.features import FEATURE_ORDER, session_vector
from shared.events import Event

BASE_TS_NS = 1_700_000_000_000_000_000


def make_event(
    *, ts_offset_s: float, target: str, action: str, payload_preview: str
) -> Event:
    return Event(
        session_id="sess-fixture",
        source="198.51.100.10",
        service="portal",
        action=action,
        target=target,
        payload_hash="",
        payload_preview=payload_preview,
        features={},
        labels={},
        ts_ns=BASE_TS_NS + int(ts_offset_s * 1_000_000_000),
    )


@pytest.fixture
def fixture_events() -> list[Event]:
    # 3 events: t=0s target /a (ok), t=1s target /b (ok), t=3s target /a
    # (action contains "failed" -> error). Payload preview lengths 0/3/10.
    return [
        make_event(ts_offset_s=0.0, target="/a", action="login_attempt", payload_preview=""),
        make_event(ts_offset_s=1.0, target="/b", action="login_attempt", payload_preview="abc"),
        make_event(
            ts_offset_s=3.0, target="/a", action="login_failed", payload_preview="abcdefghij"
        ),
    ]


def test_session_vector_hand_computed_values(fixture_events: list[Event]) -> None:
    vector = session_vector(fixture_events)

    # duration = 3s, event_count = 3 -> request_rate = 1.0
    assert vector.request_rate == pytest.approx(1.0, rel=1e-6)

    # inter-arrivals: 1000ms, 2000ms -> mean 1500, population stddev 500
    assert vector.mean_inter_arrival_ms == pytest.approx(1500.0, rel=1e-6)
    assert vector.stddev_inter_arrival_ms == pytest.approx(500.0, rel=1e-6)

    # timing_regularity = stddev / mean = 500 / 1500
    assert vector.timing_regularity == pytest.approx(500.0 / 1500.0, rel=1e-6)

    # targets: /a, /b, /a -> counts {/a: 2, /b: 1} -> entropy
    expected_entropy = -(
        (2 / 3) * math.log2(2 / 3) + (1 / 3) * math.log2(1 / 3)
    )
    assert vector.path_entropy == pytest.approx(expected_entropy, rel=1e-6)

    assert vector.unique_endpoints == pytest.approx(2.0)

    # 1 of 3 events has action "login_failed" -> error_ratio = 1/3
    assert vector.error_ratio == pytest.approx(1 / 3, rel=1e-6)

    # payload_preview lengths: 0, 3, 10 -> mean 13/3, population stddev
    sizes = [0.0, 3.0, 10.0]
    mean = sum(sizes) / 3
    variance = sum((s - mean) ** 2 for s in sizes) / 3
    assert vector.payload_size_mean == pytest.approx(mean, rel=1e-6)
    assert vector.payload_size_stddev == pytest.approx(math.sqrt(variance), rel=1e-6)

    assert vector.event_count == pytest.approx(3.0)


def test_session_vector_single_event_uses_epsilon_duration_and_zero_stats() -> None:
    single = [
        make_event(ts_offset_s=0.0, target="/only", action="page_view", payload_preview="x")
    ]
    vector = session_vector(single)

    assert vector.mean_inter_arrival_ms == 0.0
    assert vector.stddev_inter_arrival_ms == 0.0
    assert vector.timing_regularity == 0.0
    assert vector.unique_endpoints == 1.0
    assert vector.error_ratio == 0.0
    # request_rate must be finite and large (epsilon-duration guard), not
    # a divide-by-zero crash/inf.
    assert math.isfinite(vector.request_rate)
    assert vector.request_rate > 0.0


def test_session_vector_empty_list_raises() -> None:
    with pytest.raises(ValueError):
        session_vector([])


def test_to_array_matches_feature_order(fixture_events: list[Event]) -> None:
    vector = session_vector(fixture_events)
    array = vector.to_array()

    assert array.shape == (len(FEATURE_ORDER),)
    for i, name in enumerate(FEATURE_ORDER):
        assert array[i] == pytest.approx(getattr(vector, name), rel=1e-9)


def test_error_action_markers_detect_known_decoy_action_values() -> None:
    # Matches real action values emitted by decoy/dns/sinkhole.py and
    # decoy/*/server.py's connection-limit rejection path.
    events = [
        make_event(
            ts_offset_s=0.0, target="/x", action="connection_rejected_limit", payload_preview=""
        ),
        make_event(ts_offset_s=1.0, target="/y", action="dns_malformed_query", payload_preview=""),
        make_event(ts_offset_s=2.0, target="/z", action="dns_query", payload_preview=""),
    ]
    vector = session_vector(events)
    assert vector.error_ratio == pytest.approx(2 / 3, rel=1e-6)
