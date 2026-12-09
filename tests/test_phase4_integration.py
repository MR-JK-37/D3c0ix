"""Real-Postgres integration test proving `cluster_recent_sessions`,
`detect_novelty_for_recent_sessions`, and `score_recent_sessions` actually
persist real rows, same pattern as Phases 1-3's integration tests
(`db_session_factory` fixture against the real `decoix-postgres-test`
container).
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from analysis.behaviour.clustering import cluster_recent_sessions
from analysis.classification.pipeline import classify_recent_sessions
from analysis.novelty.detector import detect_novelty_for_recent_sessions
from analysis.risk.scoring import score_recent_sessions
from server.models import CampaignRow, ClassificationRow, EventRow, RiskScoreRow, SessionRow
from shared.events import Event


async def _insert_events(db_session_factory, session_id: str, events: list[Event]) -> None:
    async with db_session_factory() as db_session:
        async with db_session.begin():
            for event in events:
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
            db_session.add(
                SessionRow(
                    session_id=session_id,
                    source=events[0].source,
                    first_seen_ts_ns=events[0].ts_ns,
                    last_seen_ts_ns=events[-1].ts_ns,
                    service_set=[events[0].service],
                    event_count=len(events),
                    status="open",
                )
            )


def _brute_force_events(session_id: str, base_ts_ns: int) -> list[Event]:
    return [
        Event(
            session_id=session_id,
            source="198.51.100.21",
            service="portal",
            action="login_attempt",
            target="/login",
            payload_hash="hash-same-credentials",
            payload_preview="",
            features={},
            labels={},
            ts_ns=base_ts_ns + i * 2_000_000_000,
        )
        for i in range(5)
    ]


def _benign_events(session_id: str, base_ts_ns: int) -> list[Event]:
    return [
        Event(
            session_id=session_id,
            source="198.51.100.22",
            service="portal",
            action="page_view",
            target=f"/page{i}",
            payload_hash="",
            payload_preview="hello",
            features={},
            labels={},
            ts_ns=base_ts_ns + i * 5_000_000_000,
        )
        for i in range(3)
    ]


@pytest.mark.asyncio
async def test_phase4_pipelines_persist_real_rows(db_session_factory) -> None:
    base_ts_ns = 1_700_000_000_000_000_000
    brute_force_session_id = str(uuid.uuid4())
    # A second, near-identical brute-force session so clustering has two
    # behaviourally-similar members to actually form a (non-noise)
    # cluster around (HDBSCAN's default min_cluster_size here is 2 — a
    # single brute-force session plus one dissimilar benign session
    # would legitimately all end up as noise, which would make this
    # integration test flaky on the exact thing it's trying to prove).
    brute_force_session_id_2 = str(uuid.uuid4())
    # HDBSCAN needs at least two members on BOTH sides to reliably form
    # two non-noise clusters at this tiny sample size (empirically
    # verified: 2 near-identical brute-force vectors + 1 lone benign
    # vector all come back as noise — HDBSCAN's cluster-stability
    # condensation needs more than a single point on the minority side;
    # 2-and-2 clusters reliably). A second benign session is added for
    # exactly this reason, not to test anything about benign behaviour
    # itself.
    benign_session_id = str(uuid.uuid4())
    benign_session_id_2 = str(uuid.uuid4())

    await _insert_events(
        db_session_factory, brute_force_session_id, _brute_force_events(brute_force_session_id, base_ts_ns)
    )
    await _insert_events(
        db_session_factory,
        brute_force_session_id_2,
        _brute_force_events(brute_force_session_id_2, base_ts_ns + 1_000_000_000),
    )
    await _insert_events(
        db_session_factory, benign_session_id, _benign_events(benign_session_id, base_ts_ns)
    )
    await _insert_events(
        db_session_factory,
        benign_session_id_2,
        _benign_events(benign_session_id_2, base_ts_ns + 1_000_000_000),
    )

    # Phase 3 classification must run first: novelty attaches onto an
    # existing ClassificationRow.
    classified_count = await classify_recent_sessions(db_session_factory)
    assert classified_count >= 4

    clustered_count = await cluster_recent_sessions(db_session_factory)
    assert clustered_count >= 4

    novelty_scored_count = await detect_novelty_for_recent_sessions(db_session_factory)
    assert novelty_scored_count >= 4

    risk_scored_count = await score_recent_sessions(db_session_factory)
    assert risk_scored_count >= 4

    async with db_session_factory() as db_session:
        brute_force_classification = await db_session.scalar(
            select(ClassificationRow).where(
                ClassificationRow.session_id == brute_force_session_id
            )
        )
        brute_force_risk = await db_session.scalar(
            select(RiskScoreRow).where(RiskScoreRow.session_id == brute_force_session_id)
        )
        benign_risk = await db_session.scalar(
            select(RiskScoreRow).where(RiskScoreRow.session_id == benign_session_id)
        )
        all_campaigns = (await db_session.execute(select(CampaignRow))).scalars().all()
        our_campaigns = [
            c
            for c in all_campaigns
            if brute_force_session_id in c.session_ids
            or brute_force_session_id_2 in c.session_ids
            or benign_session_id in c.session_ids
        ]

        brute_force_session_row = await db_session.scalar(
            select(SessionRow).where(SessionRow.session_id == brute_force_session_id)
        )

    assert brute_force_classification is not None
    assert brute_force_classification.attack_type == "brute_force"
    # Novelty pipeline really ran and wrote something onto this row.
    assert brute_force_classification.novelty != {}
    assert "anomaly_score" in brute_force_classification.novelty
    assert "top_contributing_features" in brute_force_classification.novelty

    assert brute_force_risk is not None
    assert brute_force_risk.score > 0.0
    assert brute_force_risk.severity in {"low", "medium", "high", "critical"}
    assert "top_contributors" in brute_force_risk.contributing_factors

    assert benign_risk is not None

    # Clustering persisted at least one real CampaignRow that actually
    # contains one of our two sessions (2 sessions >= the default
    # min_cluster_size of 2), and set the reverse-lookup campaign_id on
    # the session row.
    assert len(our_campaigns) >= 1
    assert brute_force_session_row is not None
    assert brute_force_session_row.campaign_id is not None
