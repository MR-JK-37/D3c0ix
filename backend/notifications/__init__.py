"""Live notification & WebSocket broadcast hub with persistent fallback."""
from __future__ import annotations

import asyncio
from typing import Any
from fastapi import WebSocket
from sqlalchemy.ext.asyncio import AsyncSession
from backend.models import NotificationRecord


class LiveHub:
    """Manages active WebSocket subscribers for real-time dashboard updates."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(ws)

    async def broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        message = {"type": event_type, "data": payload}
        async with self._lock:
            targets = list(self._connections)
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    self._connections.discard(ws)


live_hub = LiveHub()


async def emit_notification(
    db: AsyncSession,
    title: str,
    message: str,
    severity: str = "info",
    category: str = "system",
    source_id: str | None = None,
) -> NotificationRecord:
    """Persist notification to DB (guaranteed delivery) and broadcast over WebSocket."""
    rec = NotificationRecord(
        title=title,
        message=message,
        severity=severity,
        category=category,
        source_id=source_id,
    )
    db.add(rec)
    await db.flush()
    await live_hub.broadcast(
        "notification",
        {
            "id": rec.id,
            "title": title,
            "message": message,
            "severity": severity,
            "category": category,
            "source_id": source_id,
            "created_at": rec.created_at.isoformat() if rec.created_at else None,
        },
    )
    return rec

