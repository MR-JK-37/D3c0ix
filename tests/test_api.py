"""Integration tests for the D3c0ix FastAPI Read API (server/api/app.py)."""

from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy import text

from server.api.app import create_api_app
from server.models import (
    CampaignRow,
    ClassificationRow,
    EventRow,
    RiskScoreRow,
    SessionRow,
)


@pytest.mark.asyncio
async def test_api_read_endpoints_return_real_persisted_rows(db_session_factory):
    async with db_session_factory() as db:
        await db.execute(
            text("TRUNCATE TABLE classifications, risk_scores, campaigns RESTART IDENTITY CASCADE")
        )
        sid = str(uuid.uuid4())
        eid = str(uuid.uuid4())
        cid = str(uuid.uuid4())
        rid = str(uuid.uuid4())
        camp_id = str(uuid.uuid4())
        ts = 1_700_000_000_000_000_000

        db.add(
            SessionRow(
                session_id=sid,
                source="10.0.0.42",
                first_seen_ts_ns=ts,
                last_seen_ts_ns=ts + 1_000_000_000,
                service_set=["portal"],
                event_count=1,
                status="open",
                campaign_id=camp_id,
            )
        )
        db.add(
            EventRow(
                event_id=eid,
                schema_version=1,
                ts_ns=ts,
                session_id=sid,
                source="10.0.0.42",
                service="portal",
                action="login_attempt",
                target="/login",
                payload_hash="abc123",
                payload_preview="user=admin",
                features={},
                labels={"honeytoken_used": "true"},
                ingest_latency_ms=12.5,
            )
        )
        db.add(
            ClassificationRow(
                classification_id=cid,
                session_id=sid,
                attack_type="honeytoken_interaction",
                confidence=0.9,
                rule_hits={"matched_rule_ids": ["honeytoken_interaction"]},
                model_version="rule-engine-v1",
                created_ts_ns=ts + 2_000_000_000,
                novelty={
                    "anomaly_score": 0.42,
                    "is_novel": False,
                    "previously_unseen": False,
                    "top_contributing_features": [],
                },
            )
        )
        db.add(
            RiskScoreRow(
                risk_score_id=rid,
                session_id=sid,
                score=92.0,
                severity="critical",
                contributing_factors={"top_contributors": [{"name": "rule_severity", "value": 90.0}]},
                created_ts_ns=ts + 2_500_000_000,
            )
        )
        db.add(
            CampaignRow(
                campaign_id=camp_id,
                name="campaign-0",
                session_ids=[sid],
                first_seen_ts_ns=ts,
                last_seen_ts_ns=ts + 1_000_000_000,
                pattern_summary={"session_count": 1},
                novelty_flag=False,
            )
        )
        await db.commit()

    app = create_api_app(session_factory=db_session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/health")).status_code == 200

        sessions_resp = await client.get("/sessions")
        assert sessions_resp.status_code == 200
        assert sessions_resp.json()["total"] == 1
        assert sessions_resp.json()["items"][0]["session_id"] == sid

        enriched_resp = await client.get("/sessions/enriched")
        assert enriched_resp.status_code == 200
        assert len(enriched_resp.json()) == 1
        assert enriched_resp.json()[0]["risk_score"]["severity"] == "critical"

        assert (await client.get(f"/sessions/{sid}")).status_code == 200
        assert (await client.get("/sessions/nonexistent")).status_code == 404

        ev_resp = await client.get(f"/sessions/{sid}/events")
        assert ev_resp.status_code == 200
        assert ev_resp.json()["total"] == 1
        assert ev_resp.json()["items"][0]["event_id"] == eid

        risk_resp = await client.get(f"/sessions/{sid}/risk")
        assert risk_resp.status_code == 200
        assert risk_resp.json()["score"] == 92.0

        cls_resp = await client.get(f"/sessions/{sid}/classification")
        assert cls_resp.status_code == 200
        assert cls_resp.json()["attack_type"] == "honeytoken_interaction"

        camp_resp = await client.get("/campaigns")
        assert camp_resp.status_code == 200
        assert camp_resp.json()["total"] == 1

        recent_resp = await client.get("/events/recent")
        assert recent_resp.status_code == 200
        assert recent_resp.json()["total"] == 1

        metrics_resp = await client.get("/metrics/ps03")
        assert metrics_resp.status_code == 200
        m = metrics_resp.json()
        assert m["total_sessions"] == 1
        assert m["classified_sessions"] == 1
        assert m["total_events"] == 1
        assert m["honeytoken_events"] == 1
        assert m["risk_band_counts"]["critical"] == 1
        assert m["attack_category_counts"]["honeytoken_interaction"] == 1

