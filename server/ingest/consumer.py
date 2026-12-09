"""Async ingest consumer: reads from Redis Streams, persists into Postgres.

Implements the "Async ingest consumer" box of docs/architecture.md: for
each event read via XREADGROUP, it upserts the owning `sessions` row and
inserts the `events` row idempotently (ON CONFLICT (event_id) DO NOTHING),
observes ingest latency, and XACKs the entry. Any exception raised while
processing a specific entry sends that event to the dead-letter stream
and still acks it, so a single bad event never blocks the stream.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from server.ingest.stream import EventStream, LatencyHistogram
from server.models import EventRow, SessionRow
from shared.events import Event

logger = logging.getLogger(__name__)

DEFAULT_GROUP = "ingest-cg"

ProcessEventFn = Callable[[async_sessionmaker[AsyncSession], Event], Awaitable[None]]


async def process_event(session_factory: async_sessionmaker[AsyncSession], event: Event) -> None:
    """Upsert the owning session row and insert the event row idempotently.

    Raises on any underlying database error; callers (run_once/run_forever)
    are responsible for routing failures to the dead-letter stream.
    """
    async with session_factory() as db_session, db_session.begin():
        existing = await db_session.get(SessionRow, event.session_id)
        if existing is None:
            service_set = [event.service]
            db_session.add(
                SessionRow(
                    session_id=event.session_id,
                    source=event.source,
                    first_seen_ts_ns=event.ts_ns,
                    last_seen_ts_ns=event.ts_ns,
                    service_set=service_set,
                    event_count=1,
                    status="open",
                )
            )
        else:
            service_set = list(existing.service_set or [])
            if event.service not in service_set:
                service_set.append(event.service)
            existing.last_seen_ts_ns = max(existing.last_seen_ts_ns, event.ts_ns)
            existing.first_seen_ts_ns = min(existing.first_seen_ts_ns, event.ts_ns)
            existing.service_set = service_set
            existing.event_count = existing.event_count + 1

        def _pg_clean(val: str) -> str:
            return val.replace("\x00", "")

        stmt = (
            pg_insert(EventRow)
            .values(
                event_id=event.event_id,
                schema_version=event.schema_version,
                ts_ns=event.ts_ns,
                session_id=_pg_clean(event.session_id),
                source=_pg_clean(event.source),
                service=_pg_clean(event.service),
                action=_pg_clean(event.action),
                target=_pg_clean(event.target),
                payload_hash=event.payload_hash,
                payload_preview=_pg_clean(event.payload_preview),
                features=event.features,
                labels=event.labels,
                ingest_latency_ms=event.ingest_latency_ms,
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
        )
        await db_session.execute(stmt)


class IngestConsumer:
    """Bundles the stream, session factory, and latency histogram used to
    run the ingest loop, with a deterministic `run_once` for tests and a
    `run_forever` for real use."""

    def __init__(
        self,
        stream: EventStream,
        session_factory: async_sessionmaker[AsyncSession],
        group: str = DEFAULT_GROUP,
        consumer_name: str = "ingest-1",
        histogram: LatencyHistogram | None = None,
    ) -> None:
        self.stream = stream
        self.session_factory = session_factory
        self.group = group
        self.consumer_name = consumer_name
        self.histogram = histogram or LatencyHistogram()

    async def run_once(
        self,
        max_events: int = 100,
        process_event_fn: ProcessEventFn = process_event,
    ) -> int:
        """Process up to `max_events` from the stream in one batch.
        Returns the number of entries processed (acked), whether they
        succeeded or were dead-lettered."""
        await self.stream.ensure_consumer_group(self.group)
        entries = await self.stream.read_events(
            group=self.group, consumer=self.consumer_name, count=max_events
        )

        processed = 0
        for entry_id, event in entries:
            try:
                await process_event_fn(self.session_factory, event)
                self.histogram.observe(event.ingest_latency_ms)
            except Exception as exc:
                logger.exception("Failed to process event %s", event.event_id)
                await self.stream.dead_letter(event, str(exc))
            finally:
                await self.stream.ack(self.group, [entry_id])
                processed += 1

        return processed

    async def run_forever(
        self,
        max_events: int = 100,
        block_ms: int = 5000,
        process_event_fn: ProcessEventFn = process_event,
    ) -> None:
        """Continuously poll the stream and process batches, blocking up
        to `block_ms` between reads when the stream is empty."""
        await self.stream.ensure_consumer_group(self.group)
        while True:
            entries = await self.stream.read_events(
                group=self.group,
                consumer=self.consumer_name,
                count=max_events,
                block_ms=block_ms,
            )
            for entry_id, event in entries:
                try:
                    await process_event_fn(self.session_factory, event)
                    self.histogram.observe(event.ingest_latency_ms)
                except Exception as exc:
                    logger.exception("Failed to process event %s", event.event_id)
                    await self.stream.dead_letter(event, str(exc))
                finally:
                    await self.stream.ack(self.group, [entry_id])


async def _run_main() -> None:
    import os
    from server.database import get_session_factory

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    stream = EventStream(redis_url=os.environ.get("REDIS_URL"))
    consumer = IngestConsumer(stream=stream, session_factory=get_session_factory())
    logger.info("Starting D3c0ix ingest consumer (group=%s)", consumer.group)
    try:
        await consumer.run_forever()
    finally:
        await stream.close()


if __name__ == "__main__":
    import asyncio

    asyncio.run(_run_main())
