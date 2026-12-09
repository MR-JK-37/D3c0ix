"""Pure per-session risk scoring (PS03 item 7), combining Phase 3's rule
classification with Phase 4's behavioural (`SessionVector`) and novelty
(`NoveltyResult`) signals into a single 0-100 score + band.

`risk_score()` is a pure function — no DB access — loading
`analysis/risk/config.yaml` once via `_load_config()` (module-level
`lru_cache`, so repeated calls in a hot loop don't re-parse YAML).
`score_recent_sessions()` is the DB-aware pipeline function, following
the same orchestration pattern as `analysis.classification.pipeline`.

**Capability-breadth signal**: the PS03 brief names "number of DISTINCT
attack_categories/services touched by the session" as the capability-
breadth input. Phase 3's `Classification` does not carry a service list,
but it does carry `matched_rule_ids` — each Phase 3 rule maps 1:1 to a
single `attack_category`/capability, so the number of DISTINCT matched
rule ids is used directly as the breadth signal here (equivalent to
counting distinct attack capabilities actually exercised against the
session, within what Phase 3's data already exposes).
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

import time
import uuid

import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from analysis.behaviour.features import SessionVector, session_vector
from analysis.classification.classifier import Classification, classify_session
from analysis.novelty.detector import NoveltyResult
from analysis.rules.engine import RuleEngine
from analysis.rules.session_window import get_distinct_session_ids, get_session_events
from server.models import RiskScoreRow

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"

Band = Literal["low", "medium", "high", "critical"]


@dataclass
class RiskScore:
    session_id: str
    score: float
    band: Band
    top_contributors: list[str]
    evaluated_at_ts_ns: int


@lru_cache(maxsize=1)
def _load_config(config_path: str = str(DEFAULT_CONFIG_PATH)) -> dict:
    with open(config_path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _band_for_score(score: float, bands_config: dict) -> Band:
    if score < bands_config["low_max"]:
        return "low"
    if score < bands_config["medium_max"]:
        return "medium"
    if score < bands_config["high_max"]:
        return "high"
    return "critical"


def _clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))


def risk_score(
    session_id: str,
    classification: Classification,
    vector: SessionVector,
    novelty: NoveltyResult,
    *,
    config_path: str = str(DEFAULT_CONFIG_PATH),
) -> RiskScore:
    """Compute the 0-100 risk score + band for one session.

    `top_contributors` is ranked by each contribution's actual weighted
    value (highest first), not arbitrary order — contributions that are
    always 0 in P0 (honey-credential reuse, reputation) are never
    included, since they contribute nothing.
    """
    config = _load_config(config_path)

    rule_cfg = config["rule_severity"]
    severity_base = rule_cfg["base_scores"].get(
        _severity_for_classification(classification), 0
    )
    rule_severity_contribution = severity_base * rule_cfg["weight"]

    breadth_cfg = config["capability_breadth"]
    distinct_categories = len(set(classification.matched_rule_ids))
    breadth_fraction = _clamp(distinct_categories / breadth_cfg["max_breadth"], 0.0, 1.0)
    capability_breadth_contribution = breadth_fraction * breadth_cfg["weight"]

    repetition_cfg = config["repetition"]
    repetition_fraction = _clamp(vector.event_count / repetition_cfg["max_events"], 0.0, 1.0)
    repetition_contribution = repetition_fraction * repetition_cfg["weight"]

    novelty_cfg = config["novelty"]
    novelty_fraction = _clamp(
        novelty.anomaly_score / novelty_cfg["max_anomaly_score"], 0.0, 1.0
    )
    novelty_contribution = novelty_fraction * novelty_cfg["weight"]

    # Always 0 in P0 (see config.yaml's documented rationale): no honey
    # phone / credential-harvesting component and no reputation feed yet.
    honey_credential_contribution = 0.0 * config["honey_credential_reuse"]["weight"]
    reputation_contribution = 0.0 * config["reputation"]["weight"]

    total_score = _clamp(
        rule_severity_contribution
        + capability_breadth_contribution
        + repetition_contribution
        + novelty_contribution
        + honey_credential_contribution
        + reputation_contribution,
        0.0,
        100.0,
    )

    band = _band_for_score(total_score, config["bands"])

    contributors: list[tuple[float, str]] = [
        (
            rule_severity_contribution,
            f"{classification.attack_category} rule-classified "
            f"(severity base {severity_base}, contribution {rule_severity_contribution:.1f})",
        ),
        (
            capability_breadth_contribution,
            f"{distinct_categories} distinct rule capabilities matched "
            f"(contribution {capability_breadth_contribution:.1f})",
        ),
        (
            repetition_contribution,
            f"{int(vector.event_count)} events in session "
            f"(contribution {repetition_contribution:.1f})",
        ),
        (
            novelty_contribution,
            f"novelty anomaly score {novelty.anomaly_score:.2f} "
            f"(contribution {novelty_contribution:.1f})",
        ),
    ]
    contributors = [c for c in contributors if c[0] > 0]
    contributors.sort(key=lambda c: c[0], reverse=True)
    top_contributors = [description for _, description in contributors]

    return RiskScore(
        session_id=session_id,
        score=total_score,
        band=band,
        top_contributors=top_contributors,
        evaluated_at_ts_ns=time.time_ns(),
    )


def _severity_for_classification(classification: Classification) -> str:
    """Classification doesn't carry severity directly (Phase 3 collapsed
    it into attack_category/confidence); re-derive it from
    attack_category via the same mapping Phase 3's rule corpus uses,
    falling back to "low" for the abnormal_unknown catch-all (matches
    Phase 3's own fallback semantics — a session with no rule matches
    gets the lowest rule-based severity contribution, with risk instead
    driven by its novelty/behaviour signals)."""
    return _CATEGORY_TO_SEVERITY.get(classification.attack_category, "low")


# Mirrors analysis/rules/corpus/*.yaml's severity per attack_category
# (see docs/PROGRESS.md's Phase 3 rule corpus table). Kept here rather
# than re-reading the YAML corpus at score time, since a session's
# Classification only records the winning category, not its severity.
_CATEGORY_TO_SEVERITY: dict[str, str] = {
    "honeytoken_interaction": "critical",
    "injection": "critical",
    "credential_stuffing": "high",
    "brute_force": "high",
    "scanning_recon": "medium",
    "abnormal_request_rate": "medium",
    "abnormal_unknown": "low",
    # Phase 6 addition: a session classify_session() now explicitly marks
    # "benign" (zero rule matches, not novel — see
    # analysis/classification/classifier.py) gets the same lowest-tier
    # rule-severity base score as abnormal_unknown. Its risk score is not
    # forced to 0 by this alone — novelty/repetition contributions can
    # still move it — but a genuinely benign session should never get a
    # rule-severity boost it didn't earn.
    "benign": "low",
}


async def score_recent_sessions(
    session_factory: async_sessionmaker,
    since_ts_ns: int | None = None,
    *,
    rule_engine: RuleEngine | None = None,
    config_path: str = str(DEFAULT_CONFIG_PATH),
) -> int:
    """Score every session with event activity since `since_ts_ns` (or
    every session with any events, if `since_ts_ns` is None) and persist
    one `RiskScoreRow` per session, upserting by `session_id`.

    For each session: loads its full event history, re-derives its
    `Classification` (via the rule engine, same as Phase 3) and
    `SessionVector`, scores novelty against the whole in-scope batch's
    vectors (consistent with `analysis.novelty.detector`'s "baseline is
    whatever has been observed so far" convention), then computes and
    persists the risk score. Returns the number of sessions scored.
    """
    from analysis.novelty.detector import NoveltyDetector

    async with session_factory() as db_session:
        session_ids = await get_distinct_session_ids(db_session, since_ts_ns=since_ts_ns)

    engine = rule_engine or RuleEngine.load_from_directory(
        Path(__file__).resolve().parent.parent / "rules" / "corpus"
    )

    sessions_events: dict[str, list] = {}
    vectors: dict[str, SessionVector] = {}
    rule_matches_by_session: dict[str, list] = {}

    for session_id in session_ids:
        async with session_factory() as db_session:
            events = await get_session_events(db_session, session_id)
        if not events:
            continue

        sessions_events[session_id] = events
        vectors[session_id] = session_vector(events)

        all_matches = []
        for event in events:
            all_matches.extend(engine.evaluate_event(event, events))
        rule_matches_by_session[session_id] = all_matches

    if not vectors:
        return 0

    # Phase 6: novelty must be fit/scored BEFORE classification, same
    # reordering as analysis/classification/pipeline.py, so a
    # zero-rule-match session can be classified "benign" (not novel)
    # rather than always falling back to "abnormal_unknown" — see
    # analysis/classification/classifier.py's docstring. The bootstrap
    # limitation (fewer than 2 sessions in scope -> no baseline -> no
    # `is_novel` verdict -> conservative `abnormal_unknown` fallback) is
    # the same documented limitation as that module.
    detector: NoveltyDetector | None = None
    if len(vectors) >= 2:
        detector = NoveltyDetector()
        detector.fit(list(vectors.values()))

    classifications: dict[str, Classification] = {}
    for session_id, vector in vectors.items():
        is_novel = detector.score(vector, rule_matched=True).is_novel if detector else None
        classifications[session_id] = classify_session(
            session_id, rule_matches_by_session[session_id], is_novel=is_novel
        )

    novelty_results: dict[str, NoveltyResult] = {}
    if detector is not None:
        for session_id, vector in vectors.items():
            rule_matched = classifications[session_id].attack_category != "abnormal_unknown"
            novelty_results[session_id] = detector.score(vector, rule_matched=rule_matched)
    else:
        for session_id in vectors:
            novelty_results[session_id] = NoveltyResult(
                session_id=session_id,
                anomaly_score=0.0,
                is_novel=False,
                top_contributing_features=[],
                previously_unseen=False,
            )

    scored_count = 0
    async with session_factory() as db_session:
        async with db_session.begin():
            for session_id in vectors:
                score = risk_score(
                    session_id,
                    classifications[session_id],
                    vectors[session_id],
                    novelty_results[session_id],
                    config_path=config_path,
                )

                existing = await db_session.scalar(
                    select(RiskScoreRow).where(RiskScoreRow.session_id == session_id)
                )
                if existing is None:
                    db_session.add(
                        RiskScoreRow(
                            risk_score_id=str(uuid.uuid4()),
                            session_id=session_id,
                            score=score.score,
                            severity=score.band,
                            contributing_factors={"top_contributors": score.top_contributors},
                            created_ts_ns=score.evaluated_at_ts_ns,
                        )
                    )
                else:
                    existing.score = score.score
                    existing.severity = score.band
                    existing.contributing_factors = {"top_contributors": score.top_contributors}
                    existing.created_ts_ns = score.evaluated_at_ts_ns

                scored_count += 1

    return scored_count
