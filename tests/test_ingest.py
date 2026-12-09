"""Real integration tests for the Redis Streams -> Postgres ingest pipeline.

These run against the actual Redis/Valkey and Postgres instances described
in tests/conftest.py. No mocks: events are genuinely published via XADD,
consumed via XREADGROUP against a real stream, and persisted with real
SQL against a real database.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select

from server.ingest.consumer import IngestConsumer
from server.ingest.stream import EventStream
from server.models import EventRow
from shared.events import Event

N_EVENTS = 20


def make_events(n: int, session_id: str | None = None) -> list[Event]:
    sid = session_id or str(uuid.uuid4())
    return [
        Event.from_raw_payload(
            session_id=sid,
            source="198.51.100.42",
            service="portal",
            action="login_attempt",
            target="/login",
            raw_payload=f"user=attacker{i}&pass=hunter{i}",
            ingest_latency_ms=float(i + 1),
        )
        for i in range(n)
    ]


@pytest.mark.asyncio
async def test_publish_and_consume_lands_exact_row_count(redis_client, db_session_factory):
    stream = EventStream(client=redis_client)
    consumer = IngestConsumer(stream=stream, session_factory=db_session_factory)

    events = make_events(N_EVENTS)
    for event in events:
        await stream.publish_event(event)

    processed = await consumer.run_once(max_events=N_EVENTS + 10)
    assert processed == N_EVENTS

    async with db_session_factory() as db_session:
        count = await db_session.scalar(select(func.count()).select_from(EventRow))
    assert count == N_EVENTS


@pytest.mark.asyncio
async def test_duplicate_delivery_is_idempotent(redis_client, db_session_factory):
    stream = EventStream(client=redis_client)
    consumer = IngestConsumer(stream=stream, session_factory=db_session_factory)

    events = make_events(N_EVENTS)
    for event in events:
        await stream.publish_event(event)
    processed_first = await consumer.run_once(max_events=N_EVENTS + 10)
    assert processed_first == N_EVENTS

    async with db_session_factory() as db_session:
        count_after_first = await db_session.scalar(select(func.count()).select_from(EventRow))
    assert count_after_first == N_EVENTS

    # Re-publish the SAME events (same event_id) to simulate duplicate
    # delivery / a consumer restart that redelivers already-processed
    # entries, then run the consumer again with a fresh consumer instance.
    for event in events:
        await stream.publish_event(event)

    consumer_after_restart = IngestConsumer(
        stream=stream, session_factory=db_session_factory, consumer_name="ingest-2"
    )
    processed_second = await consumer_after_restart.run_once(max_events=N_EVENTS + 10)
    assert processed_second == N_EVENTS  # all entries were read+acked

    async with db_session_factory() as db_session:
        count_after_second = await db_session.scalar(select(func.count()).select_from(EventRow))
    # Idempotency: no duplicate rows were created.
    assert count_after_second == N_EVENTS


@pytest.mark.asyncio
async def test_failed_processing_lands_in_deadletter_and_is_acked(redis_client, db_session_factory):
    stream = EventStream(client=redis_client)
    consumer = IngestConsumer(stream=stream, session_factory=db_session_factory)

    bad_event = Event.from_raw_payload(
        session_id=str(uuid.uuid4()),
        source="203.0.113.77",
        service="api",
        action="malformed_case",
        target="/broken",
        raw_payload="this event will be forced to fail processing",
    )
    await stream.publish_event(bad_event)

    async def always_fails(_session_factory, _event) -> None:
        raise RuntimeError("forced failure: malformed downstream write")

    processed = await consumer.run_once(max_events=10, process_event_fn=always_fails)
    assert processed == 1

    dl_entries = await stream.read_deadletter(count=10)
    assert len(dl_entries) == 1
    assert dl_entries[0]["event"]["event_id"] == bad_event.event_id
    assert "forced failure" in dl_entries[0]["error"]

    # The stream entry must still be acked (no pending entries left for
    # this consumer group), so a bad event never blocks the stream.
    pending = await redis_client.xpending("decoix:events", consumer.group)
    assert pending["pending"] == 0

    # Sanity: nothing was written to the events table for the bad event.
    async with db_session_factory() as db_session:
        row = await db_session.get(EventRow, bad_event.event_id)
    assert row is None


@pytest.mark.asyncio
async def test_latency_histogram_records_observations(redis_client, db_session_factory):
    stream = EventStream(client=redis_client)
    consumer = IngestConsumer(stream=stream, session_factory=db_session_factory)

    events = make_events(N_EVENTS)
    for event in events:
        await stream.publish_event(event)

    await consumer.run_once(max_events=N_EVENTS + 10)

    assert consumer.histogram.total_observations >= N_EVENTS
    snapshot = consumer.histogram.snapshot()
    assert sum(snapshot.values()) == consumer.histogram.total_observations
    assert sum(snapshot.values()) >= N_EVENTS
