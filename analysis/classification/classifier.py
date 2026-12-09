"""Per-session attack classification from aggregated rule matches.

`classify_session` is a pure function: given a session id and the list of
`RuleMatch`es collected for that session (across all of its events), it
picks a single primary `attack_category` and a heuristic confidence, with
no DB access. `persist_classification` is the only place in this module
that touches the database, upserting one `ClassificationRow` per session
into `server.models.ClassificationRow` via `server.database`'s async
session factory.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from analysis.rules.engine import RuleMatch
from server.models import ClassificationRow

MODEL_VERSION = "rule-engine-v1"

# Severity ranking, highest first — used to pick the winning rule match
# when multiple rules fired for a session.
SEVERITY_RANK: dict[str, int] = {"critical": 3, "high": 2, "medium": 1, "low": 0}

# Tie-break priority order when multiple matched rules share the same
# (highest) severity: lower index wins. This is a deliberate, documented
# choice — honeytoken interaction and injection are the highest-confidence,
# lowest-false-positive signals available to a rule-engine-only P0, so
# they outrank the threshold-based behavioural categories on a tie.
CATEGORY_PRIORITY: list[str] = [
    "honeytoken_interaction",
    "injection",
    "credential_stuffing",
    "brute_force",
    "scanning_recon",
    "abnormal_request_rate",
    "abnormal_unknown",
]

FALLBACK_CATEGORY = "abnormal_unknown"
FALLBACK_CONFIDENCE = 0.3


@dataclass
class Classification:
    session_id: str
    attack_category: str
    confidence: float
    matched_rule_ids: list[str]
    evaluated_at_ts_ns: int


def _category_priority_index(category: str) -> int:
    try:
        return CATEGORY_PRIORITY.index(category)
    except ValueError:
        return len(CATEGORY_PRIORITY)


def classify_session(session_id: str, rule_matches: list[RuleMatch]) -> Classification:
    """Pick the primary attack category for a session from its rule
    matches.

    Picks the highest-severity match's `attack_category`; ties (multiple
    matches at the same top severity) are broken by `CATEGORY_PRIORITY`
    above. Confidence is a simple deterministic heuristic —
    `min(1.0, 0.5 + 0.1 * len(rule_matches))` for rule-matched sessions —
    NOT a calibrated probability, since there is no trained model yet
    (that's Phase 4). A session with zero rule matches falls back to
    `abnormal_unknown` with a fixed confidence of 0.3: "we saw something
    (the caller only calls this for sessions that have events) but no
    rule explains it" — the P0, rule-engine-only novelty signal that the
    real ML novelty detector (Phase 4) will refine.
    """
    evaluated_at_ts_ns = time.time_ns()

    if not rule_matches:
        return Classification(
            session_id=session_id,
            attack_category=FALLBACK_CATEGORY,
            confidence=FALLBACK_CONFIDENCE,
            matched_rule_ids=[],
            evaluated_at_ts_ns=evaluated_at_ts_ns,
        )

    top_severity_rank = max(SEVERITY_RANK[match.severity] for match in rule_matches)
    top_matches = [m for m in rule_matches if SEVERITY_RANK[m.severity] == top_severity_rank]
    winner = min(top_matches, key=lambda m: _category_priority_index(m.attack_category))

    confidence = min(1.0, 0.5 + 0.1 * len(rule_matches))

    return Classification(
        session_id=session_id,
        attack_category=winner.attack_category,
        confidence=confidence,
        matched_rule_ids=[match.rule_id for match in rule_matches],
        evaluated_at_ts_ns=evaluated_at_ts_ns,
    )


async def persist_classification(db_session: AsyncSession, classification: Classification) -> None:
    """Upsert `classification` into `ClassificationRow`, keyed by
    `session_id` (one classification row per session; re-classifying a
    session overwrites its previous row rather than accumulating stale
    history).

    Column mapping onto the existing `ClassificationRow` schema
    (`server/models.py`, unchanged from Phase 1 — it already has every
    column Phase 3 needs):
      - `attack_type`      <- `Classification.attack_category`
      - `confidence`       <- `Classification.confidence`
      - `rule_hits`        <- `{"matched_rule_ids": [...]}`
      - `model_version`    <- `MODEL_VERSION`
      - `created_ts_ns`    <- `Classification.evaluated_at_ts_ns`
    """
    existing = await db_session.scalar(
        select(ClassificationRow).where(ClassificationRow.session_id == classification.session_id)
    )

    if existing is None:
        db_session.add(
            ClassificationRow(
                classification_id=str(uuid.uuid4()),
                session_id=classification.session_id,
                attack_type=classification.attack_category,
                confidence=classification.confidence,
                rule_hits={"matched_rule_ids": classification.matched_rule_ids},
                model_version=MODEL_VERSION,
                created_ts_ns=classification.evaluated_at_ts_ns,
            )
        )
    else:
        existing.attack_type = classification.attack_category
        existing.confidence = classification.confidence
        existing.rule_hits = {"matched_rule_ids": classification.matched_rule_ids}
        existing.model_version = MODEL_VERSION
        existing.created_ts_ns = classification.evaluated_at_ts_ns
