"""FastAPI Read API for the D3c0ix honeypot platform (PS03).

Exposes read-only endpoints over PostgreSQL (`sessions`, `events`,
`classifications`, `risk_scores`, `campaigns`) matching `server/openapi.yaml`,
plus an SSE live event stream and enriched session listing for the dashboard.
"""

import asyncio
import json
import os
import socket
import time
from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from server.api.p1_routes import create_p1_router
from server.api.p2_routes import create_p2_router
from server.api.p3_routes import create_p3_router
from server.api.schemas import (
    CampaignListOut,
    CampaignOut,
    ClassificationOut,
    EnrichedSessionOut,
    EventListOut,
    EventOut,
    Ps03MetricsOut,
    RiskScoreOut,
    SessionListOut,
    SessionOut,
)
from server.database import get_session_factory
from server.models import (
    CampaignRow,
    ClassificationRow,
    EventRow,
    RiskScoreRow,
    SessionRow,
)


def create_api_app(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    stream_factory=None,
    quarantine_dir=None,
) -> FastAPI:
    """Build the FastAPI Read API application with injectable DB session factory."""
    app = FastAPI(
        title="D3c0ix Read API",
        version="0.1.0",
        description="Read-only API for D3c0ix honeypot sessions, events, risk, campaigns, and PS03 metrics.",
    )

    cors_origins = os.environ.get(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000",
    ).split(",")

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[origin.strip() for origin in cors_origins if origin.strip()],
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    def _get_factory() -> async_sessionmaker[AsyncSession]:
        return session_factory if session_factory is not None else get_session_factory()

    async def get_db() -> AsyncIterator[AsyncSession]:
        factory = _get_factory()
        async with factory() as session:
            yield session

    DbSession = Annotated[AsyncSession, Depends(get_db)]

    @app.get("/health")
    async def health(db: DbSession) -> dict[str, str]:
        await db.execute(select(1))
        return {"status": "ok"}

    @app.get("/decoys/status")
    async def decoys_status(db: DbSession) -> dict[str, Any]:
        """Real health and event-count telemetry for all Cloud Decoy Twin services."""
        svc_rows = (
            await db.execute(
                select(
                    EventRow.service,
                    func.count(EventRow.event_id),
                    func.max(EventRow.ts_ns),
                ).group_by(EventRow.service)
            )
        ).all()
        stats_by_svc = {svc: (int(cnt), int(last_ts or 0)) for svc, cnt, last_ts in svc_rows}

        targets = [
            ("portal", os.environ.get("DECOY_PORTAL_HOST", "decoy_portal"), int(os.environ.get("PORTAL_PORT", "8080")), "HTTP login portal + fake REST API"),
            ("adb", os.environ.get("DECOY_ADB_HOST", "decoy_adb"), int(os.environ.get("ADB_PORT", "5037")), "ADB-over-TCP protocol decoy"),
            ("dns", os.environ.get("DECOY_DNS_HOST", "decoy_dns"), int(os.environ.get("DNS_PORT", "5353")), "Passive DNS sinkhole (UDP)"),
            ("tcp_catchall", os.environ.get("DECOY_TCP_HOST", "decoy_tcp"), int(os.environ.get("TCP_CATCHALL_PORT", "9999")), "TCP protocol fingerprinter"),
            ("phishing_browser", os.environ.get("DECOY_BROWSER_HOST", "browser_worker"), int(os.environ.get("BROWSER_WORKER_PORT", "8090")), "Isolated Playwright browser worker"),
        ]

        services: list[dict[str, Any]] = []
        for svc_id, host, port, desc in targets:
            cnt, last_ts = stats_by_svc.get(svc_id, (0, 0))
            reachable = False
            detail = "Not listening or not reachable from API host"
            if svc_id == "dns":
                # Probe the UDP DNS sinkhole with a minimal A-record query
                try:
                    probe_pkt = (
                        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                        b"\x05probe\x05local\x00\x00\x01\x00\x01"
                    )
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
                        udp_sock.settimeout(0.5)
                        udp_sock.sendto(probe_pkt, (host, port))
                        resp, _ = udp_sock.recvfrom(512)
                    reachable = len(resp) >= 12 and resp[:2] == b"\x12\x34"
                    detail = f"UDP DNS {host}:{port} replied ({len(resp)} bytes)"
                except OSError as exc:
                    detail = f"UDP {host}:{port} unreachable ({exc.__class__.__name__})"
            elif svc_id == "adb":
                # Probe the ADB decoy with a real CNXN handshake frame
                try:
                    payload = b"host::d3c0ix-probe\x00"
                    cnxn_hdr = (
                        b"CNXN"
                        + (0x01000000).to_bytes(4, "little")
                        + (4096).to_bytes(4, "little")
                        + len(payload).to_bytes(4, "little")
                        + (sum(payload) & 0xFFFFFFFF).to_bytes(4, "little")
                        + (0x4E584E43 ^ 0xFFFFFFFF).to_bytes(4, "little")
                    )
                    with socket.create_connection((host, port), timeout=0.6) as s:
                        s.settimeout(0.6)
                        s.sendall(cnxn_hdr + payload)
                        banner = s.recv(64)
                    reachable = banner.startswith(b"CNXN")
                    detail = f"ADB CNXN handshake {'verified' if reachable else 'unexpected banner'} on {host}:{port}"
                except OSError as exc:
                    detail = f"ADB {host}:{port} unreachable ({exc.__class__.__name__})"
            elif svc_id in ("portal", "phishing_browser"):
                try:
                    path = "/" if svc_id == "portal" else "/health"
                    req_bytes = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode("ascii")
                    with socket.create_connection((host, port), timeout=0.6) as s:
                        s.settimeout(0.6)
                        s.sendall(req_bytes)
                        head = s.recv(128).decode("ascii", errors="replace")
                    reachable = "200 OK" in head
                    detail = f"HTTP {path} on {host}:{port} -> {head.splitlines()[0] if head else 'empty'}"
                except OSError as exc:
                    detail = f"HTTP {host}:{port} unreachable ({exc.__class__.__name__})"
            else:
                try:
                    with socket.create_connection((host, port), timeout=0.5):
                        reachable = True
                        detail = f"TCP {host}:{port} reachable"
                except OSError as exc:
                    detail = f"{host}:{port} unreachable ({exc.__class__.__name__})"
            services.append(
                {
                    "service": svc_id,
                    "description": desc,
                    "host": host,
                    "port": port,
                    "status": "ACTIVE" if reachable else "UNREACHABLE",
                    "reachable": reachable,
                    "events_processed": cnt,
                    "last_event_ts_ns": last_ts,
                    "detail": detail,
                }
            )

        return {
            "checked_at_ns": time.time_ns(),
            "services": services,
        }

    @app.get("/sessions", response_model=SessionListOut)
    async def list_sessions(
        db: DbSession,
        status: Literal["open", "closed"] | None = Query(default=None),
        source: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> SessionListOut:
        filters = []
        if status is not None:
            filters.append(SessionRow.status == status)
        if source is not None:
            filters.append(SessionRow.source == source)

        count_stmt = select(func.count()).select_from(SessionRow)
        items_stmt = (
            select(SessionRow)
            .order_by(SessionRow.last_seen_ts_ns.desc())
            .limit(limit)
            .offset(offset)
        )
        for cond in filters:
            count_stmt = count_stmt.where(cond)
            items_stmt = items_stmt.where(cond)

        total = (await db.execute(count_stmt)).scalar_one()
        rows = (await db.execute(items_stmt)).scalars().all()
        return SessionListOut(
            items=[SessionOut.model_validate(r) for r in rows],
            total=total,
        )

    @app.get("/sessions/enriched", response_model=list[EnrichedSessionOut])
    async def list_enriched_sessions(
        db: DbSession,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[EnrichedSessionOut]:
        sessions = (
            await db.execute(
                select(SessionRow)
                .order_by(SessionRow.last_seen_ts_ns.desc())
                .limit(limit)
                .offset(offset)
            )
        ).scalars().all()
        if not sessions:
            return []

        session_ids = [s.session_id for s in sessions]
        cls_rows = (
            await db.execute(
                select(ClassificationRow).where(ClassificationRow.session_id.in_(session_ids))
            )
        ).scalars().all()
        risk_rows = (
            await db.execute(
                select(RiskScoreRow).where(RiskScoreRow.session_id.in_(session_ids))
            )
        ).scalars().all()

        cls_by_sid = {c.session_id: c for c in cls_rows}
        risk_by_sid = {r.session_id: r for r in risk_rows}

        return [
            EnrichedSessionOut(
                session=SessionOut.model_validate(s),
                classification=(
                    ClassificationOut.model_validate(cls_by_sid[s.session_id])
                    if s.session_id in cls_by_sid
                    else None
                ),
                risk_score=(
                    RiskScoreOut.model_validate(risk_by_sid[s.session_id])
                    if s.session_id in risk_by_sid
                    else None
                ),
            )
            for s in sessions
        ]

    @app.get("/sessions/{session_id}", response_model=SessionOut)
    async def get_session(
        session_id: str,
        db: DbSession,
    ) -> SessionOut:
        row = (
            await db.execute(select(SessionRow).where(SessionRow.session_id == session_id))
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Session not found")
        return SessionOut.model_validate(row)

    @app.get("/sessions/{session_id}/events", response_model=EventListOut)
    async def list_session_events(
        session_id: str,
        db: DbSession,
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> EventListOut:
        session_exists = (
            await db.execute(
                select(SessionRow.session_id).where(SessionRow.session_id == session_id)
            )
        ).scalar_one_or_none()
        if session_exists is None:
            raise HTTPException(status_code=404, detail="Session not found")

        total = (
            await db.execute(
                select(func.count())
                .select_from(EventRow)
                .where(EventRow.session_id == session_id)
            )
        ).scalar_one()
        rows = (
            await db.execute(
                select(EventRow)
                .where(EventRow.session_id == session_id)
                .order_by(EventRow.ts_ns.asc())
                .limit(limit)
                .offset(offset)
            )
        ).scalars().all()
        return EventListOut(
            items=[EventOut.model_validate(r) for r in rows],
            total=total,
        )

    @app.get("/sessions/{session_id}/risk", response_model=RiskScoreOut)
    async def get_session_risk(
        session_id: str,
        db: DbSession,
    ) -> RiskScoreOut:
        row = (
            await db.execute(
                select(RiskScoreRow)
                .where(RiskScoreRow.session_id == session_id)
                .order_by(RiskScoreRow.created_ts_ns.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Risk score not found for session")
        return RiskScoreOut.model_validate(row)

    @app.get("/sessions/{session_id}/classification", response_model=ClassificationOut)
    async def get_session_classification(
        session_id: str,
        db: DbSession,
    ) -> ClassificationOut:
        row = (
            await db.execute(
                select(ClassificationRow)
                .where(ClassificationRow.session_id == session_id)
                .order_by(ClassificationRow.created_ts_ns.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="Classification not found for session")
        return ClassificationOut.model_validate(row)

    @app.get("/events/recent", response_model=EventListOut)
    async def list_recent_events(
        db: DbSession,
        limit: int = Query(default=50, ge=1, le=500),
        service: str | None = Query(default=None),
    ) -> EventListOut:
        count_stmt = select(func.count()).select_from(EventRow)
        items_stmt = select(EventRow).order_by(EventRow.ts_ns.desc()).limit(limit)
        if service is not None:
            count_stmt = count_stmt.where(EventRow.service == service)
            items_stmt = items_stmt.where(EventRow.service == service)

        total = (await db.execute(count_stmt)).scalar_one()
        rows = (await db.execute(items_stmt)).scalars().all()
        return EventListOut(
            items=[EventOut.model_validate(r) for r in rows],
            total=total,
        )

    @app.get("/events/stream")
    async def stream_events(
        since_ts_ns: int = Query(default=0),
    ) -> StreamingResponse:
        """Server-Sent Events (SSE) stream of newly persisted events."""

        async def _event_generator() -> AsyncIterator[str]:
            last_ts = since_ts_ns if since_ts_ns > 0 else time.time_ns() - 60_000_000_000
            seen_ids: set[str] = set()
            factory = _get_factory()
            while True:
                try:
                    async with factory() as db:
                        rows = (
                            await db.execute(
                                select(EventRow)
                                .where(EventRow.ts_ns >= last_ts)
                                .order_by(EventRow.ts_ns.asc())
                                .limit(50)
                            )
                        ).scalars().all()
                    for row in rows:
                        if row.event_id in seen_ids:
                            continue
                        seen_ids.add(row.event_id)
                        if len(seen_ids) > 2000:
                            seen_ids.clear()
                        last_ts = max(last_ts, row.ts_ns)
                        payload = EventOut.model_validate(row).model_dump_json()
                        yield f"event: decoy_event\ndata: {payload}\n\n"
                    yield f": heartbeat {json.dumps({'ts_ns': time.time_ns()})}\n\n"
                except asyncio.CancelledError:
                    break
                await asyncio.sleep(1.5)

        return StreamingResponse(_event_generator(), media_type="text/event-stream")

    @app.get("/campaigns", response_model=CampaignListOut)
    async def list_campaigns(
        db: DbSession,
        novelty_flag: bool | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> CampaignListOut:
        count_stmt = select(func.count()).select_from(CampaignRow)
        items_stmt = (
            select(CampaignRow)
            .order_by(CampaignRow.last_seen_ts_ns.desc())
            .limit(limit)
            .offset(offset)
        )
        if novelty_flag is not None:
            count_stmt = count_stmt.where(CampaignRow.novelty_flag == novelty_flag)
            items_stmt = items_stmt.where(CampaignRow.novelty_flag == novelty_flag)

        total = (await db.execute(count_stmt)).scalar_one()
        rows = (await db.execute(items_stmt)).scalars().all()
        return CampaignListOut(
            items=[CampaignOut.model_validate(r) for r in rows],
            total=total,
        )

    @app.get("/metrics/ps03", response_model=Ps03MetricsOut)
    async def get_ps03_metrics(
        db: DbSession,
        window_start_ts_ns: int | None = Query(default=None),
        window_end_ts_ns: int | None = Query(default=None),
    ) -> Ps03MetricsOut:
        ev_filters = []
        if window_start_ts_ns is not None:
            ev_filters.append(EventRow.ts_ns >= window_start_ts_ns)
        if window_end_ts_ns is not None:
            ev_filters.append(EventRow.ts_ns <= window_end_ts_ns)

        ev_agg_stmt = select(
            func.count(EventRow.event_id),
            func.min(EventRow.ts_ns),
            func.max(EventRow.ts_ns),
            func.avg(EventRow.ingest_latency_ms),
        )
        for cond in ev_filters:
            ev_agg_stmt = ev_agg_stmt.where(cond)
        total_events, min_ts, max_ts, avg_latency = (await db.execute(ev_agg_stmt)).one()

        total_sessions = (
            await db.execute(select(func.count()).select_from(SessionRow))
        ).scalar_one()
        total_campaigns = (
            await db.execute(select(func.count()).select_from(CampaignRow))
        ).scalar_one()

        cls_rows = (await db.execute(select(ClassificationRow))).scalars().all()
        risk_rows = (await db.execute(select(RiskScoreRow))).scalars().all()

        attack_category_counts: dict[str, int] = {}
        novel_sessions = 0
        for row in cls_rows:
            attack_category_counts[row.attack_type] = (
                attack_category_counts.get(row.attack_type, 0) + 1
            )
            if isinstance(row.novelty, dict) and row.novelty.get("previously_unseen"):
                novel_sessions += 1

        risk_band_counts: dict[str, int] = {}
        for r in risk_rows:
            risk_band_counts[r.severity] = risk_band_counts.get(r.severity, 0) + 1

        svc_stmt = select(EventRow.service, func.count(EventRow.event_id)).group_by(EventRow.service)
        for cond in ev_filters:
            svc_stmt = svc_stmt.where(cond)
        service_event_counts = {
            svc: cnt for svc, cnt in (await db.execute(svc_stmt)).all()
        }

        events_rows = (
            await db.execute(
                select(EventRow.labels).where(*ev_filters) if ev_filters else select(EventRow.labels)
            )
        ).scalars().all()
        honeytoken_events = sum(
            1
            for labels in events_rows
            if isinstance(labels, dict) and labels.get("honeytoken_used") == "true"
        )

        start_ns = int(window_start_ts_ns or min_ts or 0)
        end_ns = int(window_end_ts_ns or max_ts or 0)
        duration_s = max(0.001, (end_ns - start_ns) / 1_000_000_000) if end_ns > start_ns else 1.0
        throughput_eps = float(total_events or 0) / duration_s

        return Ps03MetricsOut(
            window_start_ts_ns=start_ns,
            window_end_ts_ns=end_ns,
            total_sessions=int(total_sessions or 0),
            classified_sessions=len(cls_rows),
            total_events=int(total_events or 0),
            total_campaigns=int(total_campaigns or 0),
            novel_sessions=novel_sessions,
            honeytoken_events=honeytoken_events,
            average_ingest_latency_ms=float(avg_latency or 0.0),
            processing_throughput_eps=throughput_eps,
            risk_band_counts=risk_band_counts,
            attack_category_counts=attack_category_counts,
            service_event_counts=service_event_counts,
        )

    app.include_router(
        create_p1_router(
            get_db_dep=get_db,
            stream_factory=stream_factory,
            quarantine_dir=quarantine_dir,
        )
    )
    app.include_router(
        create_p2_router(
            get_db_dep=get_db,
            quarantine_dir=quarantine_dir,
        )
    )
    app.include_router(create_p3_router(get_db_dep=get_db))

    return app


app = create_api_app()


def main() -> None:
    host = os.environ.get("API_HOST", "0.0.0.0")
    port = int(os.environ.get("API_PORT", "8000"))
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
