"""Persistence helper: fetch recent events for a session from Postgres.

Kept separate from `analysis.rules.engine` so the rule engine itself stays
a pure function with no DB/Redis access. This module is the only place in
`analysis.rules` that touches `server.models.EventRow`/a DB session.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from server.models import EventRow
from shared.events import Event


def _event_row_to_event(row: EventRow) -> Event:
    return Event(
        event_id=row.event_id,
        schema_version=row.schema_version,
        ts_ns=row.ts_ns,
        session_id=row.session_id,
        source=row.source,
        service=row.service,
        action=row.action,
        target=row.target,
        payload_hash=row.payload_hash,
        payload_preview=row.payload_preview,
        features=row.features or {},
        labels=row.labels or {},
        ingest_latency_ms=row.ingest_latency_ms,
    )


async def get_session_events(
    db_session: AsyncSession,
    session_id: str,
    *,
    before_ts_ns: int | None = None,
    window_seconds: float | None = None,
) -> list[Event]:
    """Return all events for `session_id`, sorted by `ts_ns` ascending.

    When `before_ts_ns` and `window_seconds` are both given, restricts to
    events with `ts_ns` in `[before_ts_ns - window_seconds, before_ts_ns]`.
    With neither given, returns the full session history.
    """
    stmt = select(EventRow).where(EventRow.session_id == session_id)

    if before_ts_ns is not None and window_seconds is not None:
        window_start_ns = before_ts_ns - int(window_seconds * 1_000_000_000)
        stmt = stmt.where(EventRow.ts_ns >= window_start_ns, EventRow.ts_ns <= before_ts_ns)

    stmt = stmt.order_by(EventRow.ts_ns.asc())

    result = await db_session.execute(stmt)
    rows = result.scalars().all()
    return [_event_row_to_event(row) for row in rows]


async def get_distinct_session_ids(
    db_session: AsyncSession, *, since_ts_ns: int | None = None
) -> list[str]:
    """Return distinct `session_id`s with activity since `since_ts_ns`
    (inclusive), or every session with any event when `since_ts_ns` is
    None."""
    stmt = select(EventRow.session_id).distinct()
    if since_ts_ns is not None:
        stmt = stmt.where(EventRow.ts_ns >= since_ts_ns)

    result = await db_session.execute(stmt)
    return [row[0] for row in result.all()]
