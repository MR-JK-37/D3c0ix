"""Pure feature extraction: a session's chronologically-sorted `Event`
list -> a fixed-shape, self-documenting `SessionVector`.

This module never touches a database or Redis connection — exactly like
`analysis.rules.engine`, it is a pure function over data passed in, which
is what makes it trivially unit-testable (see `tests/test_behaviour_features.py`).

Documented conventions/limitations (read before changing feature math):

- **error_ratio convention**: as of Phase 3, no decoy service sets an
  explicit `labels["outcome"]`/`labels["result"]` field (checked
  `decoy/portal/app.py`, `decoy/adb/server.py`, `decoy/dns/sinkhole.py`,
  `decoy/tcp_catchall/sniffer.py` — the only existing outcome-shaped label
  anywhere is `labels["honeytoken_used"]`, which marks a different thing).
  This module therefore adds a minimal, explicit heuristic: an event
  counts as an "error" if its `action` string contains any of
  `ERROR_ACTION_MARKERS` (`failed`, `rejected`, `invalid`, `malformed`),
  which already matches real action values emitted today
  (`connection_rejected_limit`, `dns_malformed_query`). This is a
  P0-documented convention, not a discovery of a pre-existing one — if a
  later phase adds an explicit `labels["outcome"]`, prefer that and treat
  this heuristic as the fallback.
- **payload_size proxy**: Phase 1's redaction design (`shared/events.py`)
  never stores the raw payload, only `payload_preview` (redacted/truncated
  to `PAYLOAD_PREVIEW_MAX_LEN` characters) and `payload_hash`. So
  `payload_size_mean`/`payload_size_stddev` are computed from
  `len(payload_preview)`, which is a lossy proxy for the true request
  size (it caps out at `PAYLOAD_PREVIEW_MAX_LEN` and shrinks whenever
  redaction replaces a long token with a shorter `[REDACTED]` marker).
  Documented here as an honest limitation, not corrected silently.
"""

from __future__ import annotations

import math
from collections import Counter

import numpy as np
from pydantic import BaseModel

from shared.events import Event

# Minimum session duration (seconds) used as the denominator for
# request_rate when a session has only one event (duration would
# otherwise be exactly 0, making the rate undefined/infinite).
_MIN_DURATION_SECONDS = 1e-3

# Substrings of `Event.action` that this module treats as marking a
# failed/erroneous interaction. See the module docstring's
# "error_ratio convention" note.
ERROR_ACTION_MARKERS: tuple[str, ...] = ("failed", "rejected", "invalid", "malformed")

# Fixed, documented feature order used by `SessionVector.to_array()`.
FEATURE_ORDER: tuple[str, ...] = (
    "request_rate",
    "mean_inter_arrival_ms",
    "stddev_inter_arrival_ms",
    "path_entropy",
    "error_ratio",
    "unique_endpoints",
    "payload_size_mean",
    "payload_size_stddev",
    "timing_regularity",
    "event_count",
)


class SessionVector(BaseModel):
    """Named, self-documenting behavioural feature vector for one session.

    Field order mirrors `FEATURE_ORDER` exactly — `to_array()` depends on
    this ordering, so the two must never drift apart silently.
    """

    request_rate: float
    mean_inter_arrival_ms: float
    stddev_inter_arrival_ms: float
    path_entropy: float
    error_ratio: float
    unique_endpoints: float
    payload_size_mean: float
    payload_size_stddev: float
    timing_regularity: float
    event_count: float

    def to_array(self) -> np.ndarray:
        """Return this vector as a 1D float64 numpy array, in
        `FEATURE_ORDER` order — the contract scikit-learn estimators in
        this package rely on."""
        return np.array([getattr(self, name) for name in FEATURE_ORDER], dtype=np.float64)

    @classmethod
    def feature_names(cls) -> tuple[str, ...]:
        return FEATURE_ORDER


def _is_error_event(event: Event) -> bool:
    action = event.action.lower()
    return any(marker in action for marker in ERROR_ACTION_MARKERS)


def _shannon_entropy_base2(values: list[str]) -> float:
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def session_vector(events: list[Event]) -> SessionVector:
    """Compute the behavioural feature vector for one session's events.

    `events` must already be sorted chronologically (ascending `ts_ns`) —
    this function does not re-sort, matching the contract of
    `analysis.rules.session_window.get_session_events`, which already
    returns events in `ts_ns` ascending order.
    """
    if not events:
        raise ValueError("session_vector requires at least one event")

    event_count = len(events)
    timestamps_ns = [e.ts_ns for e in events]
    duration_seconds = max(
        (timestamps_ns[-1] - timestamps_ns[0]) / 1_000_000_000, _MIN_DURATION_SECONDS
    )
    request_rate = event_count / duration_seconds

    if event_count >= 2:
        inter_arrivals_ms = [
            (timestamps_ns[i] - timestamps_ns[i - 1]) / 1_000_000 for i in range(1, event_count)
        ]
        mean_inter_arrival_ms = float(np.mean(inter_arrivals_ms))
        stddev_inter_arrival_ms = float(np.std(inter_arrivals_ms))
    else:
        mean_inter_arrival_ms = 0.0
        stddev_inter_arrival_ms = 0.0

    timing_regularity = (
        stddev_inter_arrival_ms / mean_inter_arrival_ms if mean_inter_arrival_ms > 0 else 0.0
    )

    targets = [e.target for e in events]
    path_entropy = _shannon_entropy_base2(targets)
    unique_endpoints = float(len(set(targets)))

    error_count = sum(1 for e in events if _is_error_event(e))
    error_ratio = error_count / event_count

    payload_sizes = [float(len(e.payload_preview)) for e in events]
    payload_size_mean = float(np.mean(payload_sizes))
    payload_size_stddev = float(np.std(payload_sizes))

    return SessionVector(
        request_rate=request_rate,
        mean_inter_arrival_ms=mean_inter_arrival_ms,
        stddev_inter_arrival_ms=stddev_inter_arrival_ms,
        path_entropy=path_entropy,
        error_ratio=error_ratio,
        unique_endpoints=unique_endpoints,
        payload_size_mean=payload_size_mean,
        payload_size_stddev=payload_size_stddev,
        timing_regularity=timing_regularity,
        event_count=float(event_count),
    )
