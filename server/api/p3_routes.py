"""P3 API routes: authentication, device registration, audit logs, and Ed25519 signed commands."""

import os
import secrets
import time
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from server.auth.jwt_auth import create_access_token, require_auth
from server.auth.signed_commands import SignedCommand, SignedCommandAuthority
from server.models import AuditLogRow, DeviceRow, EventRow, SessionRow, UsedNonceRow


class TokenRequest(BaseModel):
    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 3600


class DeviceRegisterRequest(BaseModel):
    device_name: str = Field(min_length=1, max_length=128)
    android_version: str = Field(default="16", max_length=32)
    privilege_tier: int = Field(default=0, ge=0, le=3)
    response_mode: str = Field(default="OBSERVE")


class DeviceRegisterResponse(BaseModel):
    device_id: str
    device_token: str
    privilege_tier: int
    response_mode: str


class SignCommandRequest(BaseModel):
    action: str = Field(min_length=1)
    target_package: str = Field(min_length=3)
    response_mode: str = Field(default="CONTAIN")
    ttl_seconds: int = Field(default=120, ge=5, le=3600)


class SignedCommandPayload(BaseModel):
    action: str
    target_package: str
    response_mode: str
    nonce: str
    exp_ts: int
    signature_b64: str


class VerifyCommandResponse(BaseModel):
    valid: bool
    reason: str


class DeviceTelemetryItem(BaseModel):
    event_id: str = Field(min_length=1)
    event_ts: int
    event_type: str
    sensor_id: str
    source_package: str | None = None
    destination_host: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: str | None = None
    payload_hash: str | None = None
    sanitised_metadata: str = ""


class DeviceTelemetryBatchResponse(BaseModel):
    accepted: int
    duplicates: int


def create_p3_router(
    *,
    get_db_dep: Any,
    authority: SignedCommandAuthority | None = None,
) -> APIRouter:
    router = APIRouter(tags=["p3"])
    auth = authority or SignedCommandAuthority()

    async def _audit(
        db: AsyncSession,
        *,
        actor: str,
        action: str,
        target: str,
        outcome: str,
        detail: str = "",
    ) -> None:
        db.add(
            AuditLogRow(
                audit_id=str(uuid.uuid4()),
                actor=actor,
                action=action,
                target=target,
                outcome=outcome,
                detail=detail,
                created_ts_ns=time.time_ns(),
            )
        )

    @router.post("/auth/token", response_model=TokenResponse)
    async def login_for_token(
        req: TokenRequest,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> TokenResponse:
        expected_user = os.environ.get("D3C0IX_ADMIN_USERNAME", "admin")
        expected_pass = os.environ.get("D3C0IX_ADMIN_PASSWORD", "change-me-before-prod")
        if os.environ.get("D3C0IX_ENV", "development").lower() == "production" and (
            expected_pass == "change-me-before-prod"
        ):
            raise HTTPException(status_code=500, detail="Production admin password not configured")

        user_ok = secrets.compare_digest(req.username, expected_user)
        pass_ok = secrets.compare_digest(req.password, expected_pass)
        if not (user_ok and pass_ok):
            await _audit(db, actor=req.username, action="auth_login", target="api", outcome="denied")
            await db.commit()
            raise HTTPException(status_code=401, detail="Invalid credentials")

        token = create_access_token(subject=req.username, role="admin")
        await _audit(db, actor=req.username, action="auth_login", target="api", outcome="allowed")
        await db.commit()
        return TokenResponse(access_token=token)

    @router.post("/devices/register", response_model=DeviceRegisterResponse)
    async def register_device(
        req: DeviceRegisterRequest,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> DeviceRegisterResponse:
        device_id = str(uuid.uuid4())
        now_ns = time.time_ns()
        db.add(
            DeviceRow(
                device_id=device_id,
                device_name=req.device_name,
                android_version=req.android_version,
                privilege_tier=req.privilege_tier,
                response_mode=req.response_mode,
                registered_ts_ns=now_ns,
                last_seen_ts_ns=now_ns,
            )
        )
        await _audit(
            db,
            actor=device_id,
            action="device_register",
            target=req.device_name,
            outcome="allowed",
            detail=f"android={req.android_version} tier={req.privilege_tier}",
        )
        await db.commit()
        token = create_access_token(subject=f"device:{device_id}", role="device", device_id=device_id)
        return DeviceRegisterResponse(
            device_id=device_id,
            device_token=token,
            privilege_tier=req.privilege_tier,
            response_mode=req.response_mode,
        )

    @router.get("/devices")
    async def list_devices(
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> list[dict[str, Any]]:
        rows = (
            await db.execute(select(DeviceRow).order_by(DeviceRow.last_seen_ts_ns.desc()).limit(100))
        ).scalars().all()
        return [
            {
                "device_id": r.device_id,
                "device_name": r.device_name,
                "android_version": r.android_version,
                "privilege_tier": r.privilege_tier,
                "response_mode": r.response_mode,
                "registered_ts_ns": r.registered_ts_ns,
            }
            for r in rows
        ]

    @router.get("/audit-logs")
    async def list_audit_logs(
        db: Annotated[AsyncSession, Depends(get_db_dep)],
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        rows = (
            await db.execute(
                select(AuditLogRow).order_by(AuditLogRow.created_ts_ns.desc()).limit(min(limit, 500))
            )
        ).scalars().all()
        return [
            {
                "audit_id": r.audit_id,
                "actor": r.actor,
                "action": r.action,
                "target": r.target,
                "outcome": r.outcome,
                "detail": r.detail,
                "created_ts_ns": r.created_ts_ns,
            }
            for r in rows
        ]

    @router.get("/commands/public-key")
    async def get_public_key() -> dict[str, str]:
        return {"algorithm": "Ed25519", "spki_b64": auth.public_key_spki_b64()}

    @router.post("/commands/sign", response_model=SignedCommandPayload)
    async def sign_command(
        req: SignCommandRequest,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
        claims: Annotated[dict[str, Any], Depends(require_auth)],
    ) -> SignedCommandPayload:
        try:
            cmd = auth.sign_command(
                action=req.action,
                target_package=req.target_package,
                response_mode=req.response_mode,
                ttl_seconds=req.ttl_seconds,
            )
        except ValueError as exc:
            await _audit(
                db,
                actor=str(claims.get("sub", "unknown")),
                action="command_sign",
                target=req.target_package,
                outcome="rejected",
                detail=str(exc),
            )
            await db.commit()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        await _audit(
            db,
            actor=str(claims.get("sub", "unknown")),
            action="command_sign",
            target=req.target_package,
            outcome="signed",
            detail=f"cmd={req.action} mode={req.response_mode}",
        )
        await db.commit()
        return SignedCommandPayload(
            action=cmd.action,
            target_package=cmd.target_package,
            response_mode=cmd.response_mode,
            nonce=cmd.nonce,
            exp_ts=cmd.exp_ts,
            signature_b64=cmd.signature_b64,
        )

    @router.post("/commands/verify", response_model=VerifyCommandResponse)
    async def verify_command(
        payload: SignedCommandPayload,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> VerifyCommandResponse:
        # Persistent DB nonce replay check before signature verification
        seen = (
            await db.execute(select(UsedNonceRow).where(UsedNonceRow.nonce == payload.nonce))
        ).scalar_one_or_none()
        if seen is not None:
            await _audit(
                db,
                actor="verifier",
                action="command_verify",
                target=payload.target_package,
                outcome="rejected",
                detail="nonce_replayed_db",
            )
            await db.commit()
            return VerifyCommandResponse(valid=False, reason="nonce_replayed")

        cmd = SignedCommand(
            action=payload.action,
            target_package=payload.target_package,
            response_mode=payload.response_mode,
            nonce=payload.nonce,
            exp_ts=payload.exp_ts,
            signature_b64=payload.signature_b64,
        )
        valid, reason = auth.verify_command(cmd)
        if valid:
            db.add(
                UsedNonceRow(
                    nonce=payload.nonce,
                    exp_ts=payload.exp_ts,
                    used_ts_ns=time.time_ns(),
                )
            )
        await _audit(
            db,
            actor="verifier",
            action="command_verify",
            target=payload.target_package,
            outcome="allowed" if valid else "rejected",
            detail=reason,
        )
        await db.commit()
        return VerifyCommandResponse(valid=valid, reason=reason)

    @router.post(
        "/v1/devices/{device_id}/events/batch",
        response_model=DeviceTelemetryBatchResponse,
    )
    async def ingest_device_events_batch(
        device_id: str,
        events: list[DeviceTelemetryItem],
        db: Annotated[AsyncSession, Depends(get_db_dep)],
        claims: Annotated[dict[str, Any], Depends(require_auth)],
    ) -> DeviceTelemetryBatchResponse:
        if claims.get("role") == "device" and claims.get("device_id") != device_id:
            raise HTTPException(status_code=403, detail="Device token does not match device_id")
        if len(events) > 200:
            raise HTTPException(status_code=400, detail="Batch size exceeds limit of 200 events")

        session_id = f"device:{device_id}"
        accepted = 0
        duplicates = 0
        now_ns = time.time_ns()

        sess = (
            await db.execute(select(SessionRow).where(SessionRow.session_id == session_id))
        ).scalar_one_or_none()
        if sess is None:
            sess = SessionRow(
                session_id=session_id,
                source=device_id,
                first_seen_ts_ns=now_ns,
                last_seen_ts_ns=now_ns,
                service_set=["android_guard"],
                event_count=0,
                status="open",
            )
            db.add(sess)

        for item in events:
            existing = (
                await db.execute(select(EventRow.event_id).where(EventRow.event_id == item.event_id))
            ).scalar_one_or_none()
            if existing is not None:
                duplicates += 1
                continue
            db.add(
                EventRow(
                    event_id=item.event_id,
                    schema_version=1,
                    ts_ns=item.event_ts * 1_000_000,
                    session_id=session_id,
                    source=device_id,
                    service=item.sensor_id,
                    action=item.event_type,
                    target=item.destination_host or item.source_package or "",
                    payload_hash=item.payload_hash or "",
                    payload_preview=item.sanitised_metadata[:256],
                    features={},
                    labels={
                        "protocol": item.protocol or "",
                        "destination_ip": item.destination_ip or "",
                    },
                    ingest_latency_ms=0.0,
                )
            )
            accepted += 1

        sess.event_count += accepted
        sess.last_seen_ts_ns = now_ns
        await db.commit()
        return DeviceTelemetryBatchResponse(accepted=accepted, duplicates=duplicates)

    return router
