"""P1 API routes: phishing link submission, hash-first lookup, per-file consent APK upload, and WS screencast."""

import asyncio
import hashlib
import os
import uuid
from pathlib import Path
from typing import Annotated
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
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.phishing_browser.service import PhishingBrowserService
from server.database import get_session_factory
from server.ingest.stream import EventStream
from server.models import EventRow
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
    event_count: int
    latest_session_id: str | None = None


class ApkUploadResponse(BaseModel):
    session_id: str
    sha256: str
    filename: str
    size_bytes: int
    status: str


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
    get_db_dep,
    stream_factory=None,
    phishing_service: PhishingBrowserService | None = None,
    frame_hub: PhishingFrameHub | None = None,
    quarantine_dir: Path | None = None,
) -> APIRouter:
    router = APIRouter(tags=["p1"])
    hub = frame_hub or PhishingFrameHub()
    q_dir = quarantine_dir or Path(os.environ.get("D3C0IX_QUARANTINE_DIR", "/tmp/decoix-quarantine"))

    def _get_stream() -> EventStream:
        return stream_factory() if stream_factory is not None else EventStream()

    @router.get("/hashes/{sha256}", response_model=HashLookupResponse)
    async def lookup_hash(
        sha256: str,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> HashLookupResponse:
        normalized = sha256.strip().lower()
        count = (
            await db.execute(
                select(func.count()).select_from(EventRow).where(EventRow.payload_hash == normalized)
            )
        ).scalar_one()
        latest_sid = None
        if count > 0:
            latest_sid = (
                await db.execute(
                    select(EventRow.session_id)
                    .where(EventRow.payload_hash == normalized)
                    .order_by(EventRow.ts_ns.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
        return HashLookupResponse(
            sha256=normalized,
            known=count > 0,
            event_count=int(count),
            latest_session_id=latest_sid,
        )

    @router.post("/links/submit", response_model=LinkSubmitResponse)
    async def submit_link(req: LinkSubmitRequest) -> LinkSubmitResponse:
        parsed = urlparse(req.url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise HTTPException(status_code=400, detail="Only http/https URLs are supported")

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
        source: Annotated[str, Form()] = "android-guard",
    ) -> ApkUploadResponse:
        if not consent_granted:
            raise HTTPException(
                status_code=403,
                detail="Per-file upload consent is required before uploading an APK",
            )

        content = await file.read()
        if not content:
            raise HTTPException(status_code=400, detail="Empty APK upload")

        sha256 = hashlib.sha256(content).hexdigest()
        session_id = str(uuid.uuid4())
        safe_name = Path(file.filename or f"{sha256}.apk").name
        q_dir.mkdir(parents=True, exist_ok=True)
        dest = q_dir / f"{sha256}.apk"
        dest.write_bytes(content)

        stream = _get_stream()
        try:
            await stream.publish_event(
                Event.from_raw_payload(
                    session_id=session_id,
                    source=source,
                    service="apk_quarantine",
                    action="apk_uploaded_with_consent",
                    target=safe_name,
                    raw_payload=f"sha256={sha256} size={len(content)}",
                    labels={"consent_granted": "true", "sha256": sha256},
                )
            )
        finally:
            if stream_factory is None:
                await stream.close()

        return ApkUploadResponse(
            session_id=session_id,
            sha256=sha256,
            filename=safe_name,
            size_bytes=len(content),
            status="queued_for_analysis",
        )

    @router.websocket("/ws/phishing/{session_id}")
    async def ws_phishing_stream(websocket: WebSocket, session_id: str) -> None:
        await hub.subscribe(session_id, websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            hub.unsubscribe(session_id, websocket)
        except asyncio.CancelledError:
            hub.unsubscribe(session_id, websocket)

    return router


__all__ = [
    "ApkUploadResponse",
    "HashLookupResponse",
    "LinkSubmitRequest",
    "LinkSubmitResponse",
    "PhishingFrameHub",
    "create_p1_router",
    "get_session_factory",
]
