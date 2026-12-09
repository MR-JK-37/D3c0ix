"""Safe session replay builder (PAVE-02 / 3.4): never re-executes original activity."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.models import HoneypotSession, InteractionRecord


async def build_session_replay(db: AsyncSession, session_id: str) -> dict | None:
    """Construct a safe, chronological replay timeline for a recorded honeypot session."""
    sess = (
        await db.execute(select(HoneypotSession).where(HoneypotSession.session_id == session_id))
    ).scalar_one_or_none()
    if sess is None:
        return None

    records = (
        await db.execute(
            select(InteractionRecord)
            .where(InteractionRecord.session_id == session_id)
            .order_by(InteractionRecord.timestamp.asc())
        )
    ).scalars().all()

    t0 = records[0].timestamp if records else sess.started_at
    frames = []
    commands = []
    requests = []
    payloads = []

    for idx, r in enumerate(records, start=1):
        offset_s = round((r.timestamp - t0).total_seconds(), 3) if t0 else 0.0
        frames.append({
            "step": idx,
            "offset_seconds": offset_s,
            "timestamp": r.timestamp.isoformat(),
            "protocol": r.protocol,
            "method": r.method,
            "path": r.path,
            "command": r.command,
            "auth_attempted": r.auth_attempted,
            "username_attempt": r.username_attempt,
            "secret_hmac": r.secret_hmac,
            "response_status": r.response_status,
            "response_summary": r.response_summary,
            "payload_sha256": r.payload_sha256,
        })
        if r.command:
            commands.append({"offset_seconds": offset_s, "command": r.command})
        if r.method or r.path:
            requests.append({"offset_seconds": offset_s, "method": r.method, "path": r.path, "status": r.response_status})
        if r.payload_sha256:
            payloads.append({"offset_seconds": offset_s, "sha256": r.payload_sha256})

    return {
        "session_id": sess.session_id,
        "source_ip": sess.source_ip,
        "dest_service": sess.dest_service,
        "adapter": sess.adapter,
        "started_at": sess.started_at.isoformat() if sess.started_at else None,
        "ended_at": sess.ended_at.isoformat() if sess.ended_at else None,
        "attack_category": sess.attack_category,
        "severity": sess.severity,
        "risk_score": sess.risk_score,
        "confidence": sess.confidence,
        "novelty_score": sess.novelty_score,
        "risk_explanation": sess.risk_explanation,
        "behavioural_summary": sess.behavioural_summary,
        "safe_replay_notice": "Read-only event reconstruction. No commands or payloads are re-executed.",
        "frames": frames,
        "command_history": commands,
        "request_history": requests,
        "payload_history": payloads,
    }

