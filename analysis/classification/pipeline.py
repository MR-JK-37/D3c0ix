"""Orchestration: classify every recently-active session.

`classify_recent_sessions` is what Phase 5's evaluation harness calls
after driving traffic through the decoys — it finds sessions with
activity since a cutoff, evaluates every event in each session against
the full rule corpus, aggregates the matches, classifies the session, and
persists the result.
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy.ext.asyncio import async_sessionmaker

from analysis.classification.classifier import classify_session, persist_classification
from analysis.rules.engine import RuleEngine
from analysis.rules.session_window import get_distinct_session_ids, get_session_events

DEFAULT_CORPUS_DIR = Path(__file__).resolve().parent.parent / "rules" / "corpus"


async def classify_recent_sessions(
    session_factory: async_sessionmaker,
    since_ts_ns: int | None = None,
    *,
    rule_engine: RuleEngine | None = None,
) -> int:
    """Classify every session with event activity since `since_ts_ns`
    (or every session with any events, if `since_ts_ns` is None).

    For each session: load its full event history, evaluate every event
    against the rule corpus (using that session's own events as
    `recent_session_events`, so threshold rules see the whole session's
    window), aggregate all resulting `RuleMatch`es, classify the session,
    and persist the classification. Returns the number of sessions
    classified.
    """
    engine = rule_engine or RuleEngine.load_from_directory(DEFAULT_CORPUS_DIR)

    async with session_factory() as db_session:
        session_ids = await get_distinct_session_ids(db_session, since_ts_ns=since_ts_ns)

    classified_count = 0
    for session_id in session_ids:
        async with session_factory() as db_session:
            session_events = await get_session_events(db_session, session_id)

        if not session_events:
            continue

        all_matches = []
        for event in session_events:
            all_matches.extend(engine.evaluate_event(event, session_events))

        classification = classify_session(session_id, all_matches)

        async with session_factory() as db_session:
            async with db_session.begin():
                await persist_classification(db_session, classification)

        classified_count += 1

    return classified_count
