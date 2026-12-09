"""Orchestration: classify every recently-active session.

`classify_recent_sessions` is what Phase 5's evaluation harness calls
after driving traffic through the decoys — it finds sessions with
activity since a cutoff, evaluates every event in each session against
the full rule corpus, aggregates the matches, classifies the session, and
persists the result.

**Phase 6 reordering**: to give `classify_session` an honest "benign" vs
"abnormal_unknown" verdict for zero-rule-match sessions (see
`analysis/classification/classifier.py`'s docstring), novelty detection
must run BEFORE classification, not after — the reverse of Phases 3/4's
order (where `detect_novelty_for_recent_sessions` ran after
classification and only *enriched* an already-decided `ClassificationRow`
with a `novelty` JSONB blob). This module now fits a `NoveltyDetector` on
every in-scope session's behaviour vector first, scores each session's
`is_novel`, and feeds that into `classify_session`.

**Bootstrapping limitation, documented honestly, not hidden**:
`NoveltyDetector.fit()` requires at least 2 baseline vectors. If this
run's scope contains 0 or 1 sessions (e.g. the very first classification
run ever against a brand-new database, or a narrow `since_ts_ns` window
that only catches one session), there is no baseline to fit at all —
`is_novel` is left `None` for every session in scope, and
`classify_session` conservatively keeps the old `abnormal_unknown`
fallback rather than guessing "benign" with nothing to compare against.
This is a real P0 limitation of a self-supervised, baseline-dependent
novelty detector with no labelled "known good" dataset, not a bug.
`detect_novelty_for_recent_sessions` (`analysis/novelty/detector.py`)
still runs afterward, unchanged, to persist the full `NoveltyResult`
(anomaly score, top contributing features, `previously_unseen`) into
`ClassificationRow.novelty` as an enrichment.
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy.ext.asyncio import async_sessionmaker

from analysis.behaviour.features import SessionVector, session_vector
from analysis.classification.classifier import classify_session, persist_classification
from analysis.novelty.detector import NoveltyDetector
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
    window), aggregate all resulting `RuleMatch`es. Before classifying,
    fit a `NoveltyDetector` baseline over every in-scope session's
    behaviour vector (see module docstring) so that a zero-rule-match
    session can be told apart as "benign" (not novel) vs
    "abnormal_unknown" (novel) rather than collapsing both into the same
    catch-all. Classify and persist each session. Returns the number of
    sessions classified.
    """
    engine = rule_engine or RuleEngine.load_from_directory(DEFAULT_CORPUS_DIR)

    async with session_factory() as db_session:
        session_ids = await get_distinct_session_ids(db_session, since_ts_ns=since_ts_ns)

    sessions_events: dict[str, list] = {}
    for session_id in session_ids:
        async with session_factory() as db_session:
            events = await get_session_events(db_session, session_id)
        if events:
            sessions_events[session_id] = events

    vectors: dict[str, SessionVector] = {
        session_id: session_vector(events) for session_id, events in sessions_events.items()
    }

    # See module docstring's "Bootstrapping limitation" note: `None` means
    # "novelty not computed — no baseline to fit yet", which
    # `classify_session` treats conservatively (falls back to
    # `abnormal_unknown`, never guesses "benign").
    is_novel_by_session: dict[str, bool | None] = dict.fromkeys(vectors)
    if len(vectors) >= 2:
        detector = NoveltyDetector()
        detector.fit(list(vectors.values()))
        for session_id, vector in vectors.items():
            # `rule_matched` only affects `NoveltyResult.previously_unseen`
            # here, which this pipeline doesn't use — only `is_novel` is
            # read below, so the placeholder value is inert.
            is_novel_by_session[session_id] = detector.score(vector, rule_matched=True).is_novel

    classified_count = 0
    for session_id, session_events in sessions_events.items():
        all_matches = []
        for event in session_events:
            all_matches.extend(engine.evaluate_event(event, session_events))

        classification = classify_session(
            session_id, all_matches, is_novel=is_novel_by_session.get(session_id)
        )

        async with session_factory() as db_session:
            async with db_session.begin():
                await persist_classification(db_session, classification)

        classified_count += 1

    return classified_count
