"""Async wrapper around redis.asyncio.Redis for the D3c0ix ingest layer.

Implements the Redis Streams side of docs/architecture.md's ingest flow:
decoys XADD to `decoix:events`; the ingest consumer group (`ingest-cg` by
convention) reads with XREADGROUP, acknowledges with XACK, and anything
that fails processing is diverted to `decoix:events:deadletter`.
"""

from __future__ import annotations

import bisect
import json
import logging
import os
from typing import Any

import redis.asyncio as redis_asyncio

from shared.events import Event

EVENTS_STREAM = "decoix:events"
DEADLETTER_STREAM = "decoix:events:deadletter"

# Fixed latency histogram buckets, in milliseconds.
DEFAULT_LATENCY_BUCKETS_MS: tuple[float, ...] = (
    1.0,
    5.0,
    10.0,
    25.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
)


def get_redis_url() -> str:
    return os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0")


def _event_to_fields(event: Event) -> dict[str, str]:
    """Serialize an Event into flat string fields suitable for XADD."""
    return {"data": event.model_dump_json()}


def _fields_to_event(fields: dict[bytes | str, bytes | str]) -> Event:
    """Deserialize the fields of a stream entry back into an Event."""
    raw = fields.get(b"data") if b"data" in fields else fields.get("data")
    if raw is None:
        raise ValueError("Missing 'data' field in stream entry")
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return Event.model_validate_json(raw)


class LatencyHistogram:
    """A simple in-process latency histogram with fixed buckets (ms).

    Not a replacement for a real metrics system — just enough to make
    ingest latency observable and testable without external dependencies.
    """

    def __init__(self, buckets_ms: tuple[float, ...] = DEFAULT_LATENCY_BUCKETS_MS) -> None:
        self._bucket_bounds: list[float] = sorted(buckets_ms)
        self._counts: list[int] = [0] * (len(self._bucket_bounds) + 1)
        self._total_observations = 0

    def observe(self, value_ms: float) -> None:
        """Record one latency observation, in milliseconds."""
        idx = bisect.bisect_left(self._bucket_bounds, value_ms)
        self._counts[idx] += 1
        self._total_observations += 1

    @property
    def total_observations(self) -> int:
        return self._total_observations

    def snapshot(self) -> dict[str, int]:
        """Return a mapping of bucket label -> observation count.

        Bucket labels are `"<=<bound>"` for each configured bound, plus a
        final `"+Inf"` bucket for anything above the largest bound.
        """
        snap: dict[str, int] = {}
        for bound, count in zip(self._bucket_bounds, self._counts):
            snap[f"<={bound:g}"] = count
        snap["+Inf"] = self._counts[-1]
        return snap


class EventStream:
    """Async wrapper around redis.asyncio.Redis implementing the ingest
    pub/sub + consumer-group + dead-letter contract used by decoys and
    the ingest consumer."""

    def __init__(self, client: redis_asyncio.Redis | None = None, redis_url: str | None = None) -> None:
        self._client = client or redis_asyncio.from_url(redis_url or get_redis_url())

    @property
    def client(self) -> redis_asyncio.Redis:
        return self._client

    async def close(self) -> None:
        await self._client.aclose()

    async def publish_event(self, event: Event) -> str:
        """XADD the event onto the main events stream. Returns the new
        stream entry id."""
        entry_id = await self._client.xadd(EVENTS_STREAM, _event_to_fields(event))  # type: ignore[arg-type]
        if isinstance(entry_id, bytes):
            entry_id = entry_id.decode("utf-8")
        return entry_id

    async def ensure_consumer_group(self, group: str, stream: str = EVENTS_STREAM) -> None:
        """Idempotently create the consumer group (MKSTREAM), ignoring the
        BUSYGROUP error raised when the group already exists."""
        try:
            await self._client.xgroup_create(stream, group, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def read_events(
        self,
        group: str,
        consumer: str,
        count: int = 10,
        stream: str = EVENTS_STREAM,
        block_ms: int | None = None,
    ) -> list[tuple[str, Event]]:
        """XREADGROUP for up to `count` new entries. Returns a list of
        (entry_id, Event) tuples. Entries that fail to deserialize into an
        Event are skipped (and left unacked, so they will be redelivered)."""
        response: Any = await self._client.xreadgroup(
            groupname=group,
            consumername=consumer,
            streams={stream: ">"},
            count=count,
            block=block_ms,
        )
        results: list[tuple[str, Event]] = []
        if not response:
            return results
        for _stream_name, entries in response:
            for entry_id, fields in entries:
                if isinstance(entry_id, bytes):
                    entry_id = entry_id.decode("utf-8")
                try:
                    event = _fields_to_event(fields)
                except (ValueError, KeyError, TypeError) as exc:
                    logging.getLogger(__name__).warning("Skipping malformed stream entry %s: %s", entry_id, exc)
                    continue
                results.append((entry_id, event))
        return results

    async def ack(self, group: str, entry_ids: list[str], stream: str = EVENTS_STREAM) -> None:
        """XACK the given entry ids for the given consumer group."""
        if not entry_ids:
            return
        await self._client.xack(stream, group, *entry_ids)

    async def dead_letter(self, event: Event, error: str) -> str:
        """XADD the event (plus the error that caused processing to fail)
        onto the dead-letter stream. Returns the new entry id."""
        fields: dict[Any, Any] = dict(_event_to_fields(event))
        fields["error"] = error
        entry_id = await self._client.xadd(DEADLETTER_STREAM, fields)
        if isinstance(entry_id, bytes):
            entry_id = entry_id.decode("utf-8")
        return entry_id

    async def deadletter_length(self) -> int:
        return await self._client.xlen(DEADLETTER_STREAM)

    async def read_deadletter(self, count: int = 100) -> list[dict[str, Any]]:
        """Read up to `count` entries from the dead-letter stream, newest
        last, decoded into plain dicts (for tests/inspection)."""
        entries: Any = await self._client.xrange(DEADLETTER_STREAM, count=count)
        results: list[dict[str, Any]] = []
        for entry_id, fields in entries:
            decoded: dict[str, Any] = {}
            for key, value in fields.items():
                if isinstance(key, bytes):
                    key = key.decode("utf-8")
                if isinstance(value, bytes):
                    value = value.decode("utf-8")
                decoded[key] = value
            if "data" in decoded:
                try:
                    decoded["event"] = json.loads(decoded["data"])
                except json.JSONDecodeError:
                    pass
            results.append(decoded)
        return results
