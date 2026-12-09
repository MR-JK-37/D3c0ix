"""P1 API routes: phishing link submission, SampleRow hash lookup, consent APK upload, jobs, and WS screencast."""

import asyncio
import hashlib
import os
import time
import uuid
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from analysis.static.apk_analyzer import MAX_APK_BYTES
from decoy.phishing_browser.service import PhishingBrowserService
from decoy.phishing_browser.ssrf import SsrfBlockedError
from server.database import get_session_factory
from server.ingest.stream import EventStream
from server.models import AnalysisJobRow, SampleRow, SessionRow
from shared.events import Event


class LinkSubmitRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    source: str = Field(default="android-guard", max_length=128)
    auto_submit_honey_creds: bool = True


class LinkSubmitResponse(BaseModel):
    session_id: str
    url: str
    final_url: str
    title: str
    login_form_detected: bool
    redirect_chain: list[str]
    scripts: list[str]
    exfil_targets: list[str]
    honey_username: str | None = None
    last_frame_b64: str | None = None


class HashLookupResponse(BaseModel):
    sha256: str
    known: bool
    sample_id: str | None = None
    latest_job_id: str | None = None
    latest_status: str | None = None
    static_result: dict[str, Any] = Field(default_factory=dict)
    dynamic_result: dict[str, Any] = Field(default_factory=dict)


class ApkUploadResponse(BaseModel):
    sample_id: str
    job_id: str
    session_id: str
    sha256: str
    filename: str
    size_bytes: int
    status: str
    duplicate: bool = False


class JobStatusResponse(BaseModel):
    job_id: str
    sample_id: str
    sha256: str
    session_id: str
    job_type: str
    status: str
    error_detail: str = ""
    static_result: dict[str, Any] = Field(default_factory=dict)
    dynamic_result: dict[str, Any] = Field(default_factory=dict)
    created_ts_ns: int
    updated_ts_ns: int


class PhishingFrameHub:
    """In-memory pub/sub hub mapping session_id -> connected WebSocket clients."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[WebSocket]] = {}
        self._latest_frames: dict[str, str] = {}

    async def subscribe(self, session_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self._subscribers.setdefault(session_id, set()).add(ws)
        if session_id in self._latest_frames:
            await ws.send_json(
                {"type": "frame", "session_id": session_id, "data": self._latest_frames[session_id]}
            )

    def unsubscribe(self, session_id: str, ws: WebSocket) -> None:
        subs = self._subscribers.get(session_id)
        if subs is not None:
            subs.discard(ws)
            if not subs:
                self._subscribers.pop(session_id, None)

    async def publish_frame(self, session_id: str, frame_b64: str) -> None:
        self._latest_frames[session_id] = frame_b64
        subs = list(self._subscribers.get(session_id, ()))
        for ws in subs:
            try:
                await ws.send_json({"type": "frame", "session_id": session_id, "data": frame_b64})
            except (WebSocketDisconnect, RuntimeError):
                self.unsubscribe(session_id, ws)


def create_p1_router(
    *,
    get_db_dep: Any,
    stream_factory: Any = None,
    phishing_service: PhishingBrowserService | None = None,
    frame_hub: PhishingFrameHub | None = None,
    quarantine_dir: Path | None = None,
) -> APIRouter:
    router = APIRouter(tags=["p1"])
    hub = frame_hub or PhishingFrameHub()
    q_dir = quarantine_dir or Path(os.environ.get("D3C0IX_QUARANTINE_DIR", "./data/quarantine"))

    def _get_stream() -> EventStream:
        return stream_factory() if stream_factory is not None else EventStream()

    @router.get("/hashes/{sha256}", response_model=HashLookupResponse)
    async def lookup_hash(
        sha256: str,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> HashLookupResponse:
        normalized = sha256.strip().lower()
        sample = (
            await db.execute(select(SampleRow).where(SampleRow.sha256 == normalized))
        ).scalar_one_or_none()
        if sample is None:
            return HashLookupResponse(sha256=normalized, known=False)

        latest_job = (
            await db.execute(
                select(AnalysisJobRow)
                .where(AnalysisJobRow.sample_id == sample.sample_id)
                .order_by(AnalysisJobRow.created_ts_ns.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        return HashLookupResponse(
            sha256=normalized,
            known=True,
            sample_id=sample.sample_id,
            latest_job_id=latest_job.job_id if latest_job else None,
            latest_status=latest_job.status if latest_job else None,
            static_result=sample.static_result or {},
            dynamic_result=sample.dynamic_result or {},
        )

    @router.get("/browser-worker/health")
    async def browser_worker_health() -> dict[str, Any]:
        worker_url = os.environ.get("PHISHING_WORKER_URL", "").strip()
        if not worker_url:
            return {
                "configured": False,
                "reachable": False,
                "status": "NOT_CONFIGURED",
                "egress_mode": os.environ.get("D3C0IX_EGRESS_MODE", "offline"),
            }
        import httpx

        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.get(f"{worker_url.rstrip('/')}/health")
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "configured": True,
                        "reachable": True,
                        "status": "ACTIVE",
                        "egress_mode": data.get("egress_mode", "unknown"),
                    }
                return {
                    "configured": True,
                    "reachable": False,
                    "status": f"HTTP_{resp.status_code}",
                }
        except httpx.HTTPError as exc:
            return {
                "configured": True,
                "reachable": False,
                "status": "UNREACHABLE",
                "detail": str(exc),
            }

    @router.post("/links/submit", response_model=LinkSubmitResponse)
    async def submit_link(req: LinkSubmitRequest) -> LinkSubmitResponse:
        parsed = urlparse(req.url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise HTTPException(status_code=400, detail="Only http/https URLs are supported")

        worker_url = os.environ.get("PHISHING_WORKER_URL", "").strip()
        if worker_url and phishing_service is None:
            import httpx

            async with httpx.AsyncClient(timeout=35.0) as client:
                resp = await client.post(
                    f"{worker_url.rstrip('/')}/inspect",
                    json=req.model_dump(),
                )
                if resp.status_code >= 400:
                    raise HTTPException(status_code=resp.status_code, detail=resp.text)
                data = resp.json()
                if data.get("last_frame_b64"):
                    await hub.publish_frame(data["session_id"], data["last_frame_b64"])
                return LinkSubmitResponse(**data)

        session_id = str(uuid.uuid4())
        svc = phishing_service
        owns_svc = False
        if svc is None:
            svc = PhishingBrowserService(_get_stream())
            owns_svc = True

        try:
            if not svc.running:
                await svc.start()
            result = await svc.inspect_url(
                req.url,
                session_id=session_id,
                source=req.source,
                auto_submit_honey_creds=req.auto_submit_honey_creds,
                frame_callback=hub.publish_frame,
            )
        except SsrfBlockedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        finally:
            if owns_svc:
                await svc.stop()

        return LinkSubmitResponse(
            session_id=result.session_id,
            url=result.url,
            final_url=result.final_url,
            title=result.title,
            login_form_detected=result.login_form_detected,
            redirect_chain=result.redirect_chain,
            scripts=result.scripts,
            exfil_targets=result.exfil_targets,
            honey_username=result.honey_credential.username if result.honey_credential else None,
            last_frame_b64=result.last_frame_b64,
        )

    @router.post("/apks/upload", response_model=ApkUploadResponse)
    async def upload_apk(
        consent_granted: Annotated[bool, Form(...)],
        file: Annotated[UploadFile, File(...)],
        db: Annotated[AsyncSession, Depends(get_db_dep)],
        source: Annotated[str, Form()] = "android-guard",
    ) -> ApkUploadResponse:
        if not consent_granted:
            raise HTTPException(
                status_code=403,
                detail="Per-file upload consent is required before uploading an APK",
            )

        content = await file.read(MAX_APK_BYTES + 1)
        if not content:
            raise HTTPException(status_code=400, detail="Empty APK upload")
        if len(content) > MAX_APK_BYTES:
            raise HTTPException(status_code=413, detail="APK exceeds maximum allowed size")
        if not content.startswith(b"PK\x03\x04"):
            raise HTTPException(status_code=400, detail="Invalid APK: missing ZIP header")

        sha256 = hashlib.sha256(content).hexdigest()
        safe_name = Path(file.filename or f"{sha256}.apk").name
        now_ns = time.time_ns()

        existing_sample = (
            await db.execute(select(SampleRow).where(SampleRow.sha256 == sha256))
        ).scalar_one_or_none()
        if existing_sample is not None:
            existing_job = (
                await db.execute(
                    select(AnalysisJobRow)
                    .where(AnalysisJobRow.sample_id == existing_sample.sample_id)
                    .order_by(AnalysisJobRow.created_ts_ns.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            return ApkUploadResponse(
                sample_id=existing_sample.sample_id,
                job_id=existing_job.job_id if existing_job else str(uuid.uuid4()),
                session_id=existing_job.session_id if existing_job else str(uuid.uuid4()),
                sha256=sha256,
                filename=existing_sample.filename,
                size_bytes=existing_sample.size_bytes,
                status=existing_job.status if existing_job else "completed",
                duplicate=True,
            )

        q_dir.mkdir(parents=True, exist_ok=True)
        dest = q_dir / f"{sha256}.apk"
        dest.write_bytes(content)

        sample_id = str(uuid.uuid4())
        job_id = str(uuid.uuid4())
        session_id = str(uuid.uuid4())

        db.add(
            SampleRow(
                sample_id=sample_id,
                sha256=sha256,
                size_bytes=len(content),
                filename=safe_name,
                source=source,
                consent_granted=True,
                consent_ts_ns=now_ns,
                storage_ref=str(dest),
                static_result={},
                dynamic_result={},
                created_ts_ns=now_ns,
                updated_ts_ns=now_ns,
            )
        )
        db.add(
            SessionRow(
                session_id=session_id,
                source=source,
                first_seen_ts_ns=now_ns,
                last_seen_ts_ns=now_ns,
                service_set=["apk_quarantine"],
                event_count=1,
                status="open",
            )
        )
        db.add(
            AnalysisJobRow(
                job_id=job_id,
                sample_id=sample_id,
                sha256=sha256,
                session_id=session_id,
                job_type="apk_full",
                status="queued",
                created_ts_ns=now_ns,
                updated_ts_ns=now_ns,
            )
        )
        await db.commit()

        stream = _get_stream()
        try:
            ev = Event.from_raw_payload(
                session_id=session_id,
                source=source,
                service="apk_quarantine",
                action="apk_uploaded_with_consent",
                target=safe_name,
                raw_payload=f"sample_id={sample_id} job_id={job_id} size={len(content)}",
                labels={"consent_granted": "true", "sha256": sha256, "job_id": job_id},
            )
            ev.payload_hash = sha256
            await stream.publish_event(ev)
        finally:
            if stream_factory is None:
                await stream.close()

        return ApkUploadResponse(
            sample_id=sample_id,
            job_id=job_id,
            session_id=session_id,
            sha256=sha256,
            filename=safe_name,
            size_bytes=len(content),
            status="queued",
            duplicate=False,
        )

    @router.get("/jobs/{job_id}", response_model=JobStatusResponse)
    async def get_job_status(
        job_id: str,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> JobStatusResponse:
        job = (
            await db.execute(select(AnalysisJobRow).where(AnalysisJobRow.job_id == job_id))
        ).scalar_one_or_none()
        if job is None:
            raise HTTPException(status_code=404, detail="Analysis job not found")
        sample = (
            await db.execute(select(SampleRow).where(SampleRow.sample_id == job.sample_id))
        ).scalar_one_or_none()
        return JobStatusResponse(
            job_id=job.job_id,
            sample_id=job.sample_id,
            sha256=job.sha256,
            session_id=job.session_id,
            job_type=job.job_type,
            status=job.status,
            error_detail=job.error_detail,
            static_result=sample.static_result if sample else {},
            dynamic_result=sample.dynamic_result if sample else {},
            created_ts_ns=job.created_ts_ns,
            updated_ts_ns=job.updated_ts_ns,
        )

    @router.websocket("/ws/phishing/{session_id}")
    async def ws_phishing_stream(websocket: WebSocket, session_id: str) -> None:
        import redis.asyncio as aioredis

        await hub.subscribe(session_id, websocket)
        redis_url = os.environ.get("REDIS_URL", "redis://redis:6379/0")
        sub_client = aioredis.from_url(redis_url)
        pubsub = sub_client.pubsub()
        await pubsub.subscribe(f"phishing:frames:{session_id}")

        async def _relay_redis() -> None:
            async for msg in pubsub.listen():
                if msg.get("type") == "message":
                    raw = msg.get("data")
                    data = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
                    await websocket.send_json({"type": "frame", "session_id": session_id, "data": data})

        relay_task = asyncio.create_task(_relay_redis())
        try:
            while True:
                await websocket.receive_text()
        except (WebSocketDisconnect, asyncio.CancelledError):
            pass
        finally:
            relay_task.cancel()
            await pubsub.unsubscribe(f"phishing:frames:{session_id}")
            await pubsub.aclose()
            await sub_client.aclose()
            hub.unsubscribe(session_id, websocket)

    return router


__all__ = [
    "ApkUploadResponse",
    "HashLookupResponse",
    "JobStatusResponse",
    "LinkSubmitRequest",
    "LinkSubmitResponse",
    "PhishingFrameHub",
    "create_p1_router",
    "get_session_factory",
]
