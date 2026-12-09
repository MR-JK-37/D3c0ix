"""Integration test for the Phase 6 background analysis worker cycle."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text

from server.models import EventRow, SessionRow
from server.worker import run_analysis_cycle


@pytest.mark.asyncio
async def test_run_analysis_cycle_processes_persisted_sessions(db_session_factory):
    async with db_session_factory() as db:
        await db.execute(
            text("TRUNCATE TABLE classifications, risk_scores, campaigns RESTART IDENTITY CASCADE")
        )
        sid = str(uuid.uuid4())
        ts = 1_700_000_000_000_000_000
        db.add(
            SessionRow(
                session_id=sid,
                source="10.0.0.99",
                first_seen_ts_ns=ts,
                last_seen_ts_ns=ts + 1_000_000_000,
                service_set=["portal"],
                event_count=1,
                status="open",
            )
        )
        db.add(
            EventRow(
                event_id=str(uuid.uuid4()),
                schema_version=1,
                ts_ns=ts,
                session_id=sid,
                source="10.0.0.99",
                service="portal",
                action="login_attempt",
                target="/login",
                payload_hash="deadbeef",
                payload_preview="username=admin",
                features={},
                labels={"honeytoken_used": "true"},
                ingest_latency_ms=4.0,
            )
        )
        await db.commit()

    summary = await run_analysis_cycle(session_factory=db_session_factory)
    assert summary["classified"] == 1
    assert summary["scored"] == 1

