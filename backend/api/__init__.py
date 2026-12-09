"""FastAPI REST & WebSocket routers for PAVE Control Plane (Zone D)."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth import create_access_token, get_current_actor, hash_password, require_role, verify_password
from backend.database import get_db
from backend.models import (
    AuditLog,
    DecoyService,
    Device,
    EndpointIncident,
    HoneypotSession,
    InteractionRecord,
    MalwareAnalysisJob,
    NotificationRecord,
    PayloadRecord,
    Policy,
    ThreatIndicator,
    User,
)
from backend.notifications import emit_notification, live_hub
from honeypot.adapters import ADAPTERS
from honeypot.event_collector import ingest_interaction
from honeypot.replay import build_session_replay
from honeypot.service_manager import service_manager
from intelligence.evaluation import LabelledSession, evaluate_detection_suite
from malware_lab.android_dynamic import run_disposable_dynamic_analysis
from malware_lab.intake import IntakeValidationError, intake_sample
from malware_lab.reporting import generate_remediation
from malware_lab.reverse_engineering import extract_re_findings
from malware_lab.static_analysis import analyze_sample_static
from shared.cryptography import redact_secret
from shared.schemas import AttackCategory, EndpointDetectionReport, InteractionEvent

router = APIRouter(prefix="/api")


class LoginReq(BaseModel):
    username: str
    password: str


class DeviceRegisterReq(BaseModel):
    device_id: str
    hostname: str
    platform: str
    agent_version: str = "0.1.0"


class ThreatIndicatorReq(BaseModel):
    ioc_type: str
    value: str
    source: str = "analyst"
    confidence: float = 0.85
    malware_family: str | None = None


@router.get("/health")
async def system_health(db: AsyncSession = Depends(get_db)):
    decoys = (await db.execute(select(DecoyService))).scalars().all()
    adapters = {name: ad.health_check().__dict__ for name, ad in ADAPTERS.items()}
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decoy_services": [
            {"id": d.id, "name": d.name, "port": d.port, "status": d.status, "health": d.health_status}
            for d in decoys
        ],
        "adapters": adapters,
    }


@router.post("/auth/login")
async def login(req: LoginReq, db: AsyncSession = Depends(get_db)):
    user = (await db.execute(select(User).where(User.username == req.username))).scalar_one_or_none()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(user.username, user.role)
    return {"access_token": token, "token_type": "bearer", "role": user.role}


@router.post("/auth/register")
async def register(req: LoginReq, db: AsyncSession = Depends(get_db)):
    existing = (await db.execute(select(User).where(User.username == req.username))).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")
    user = User(username=req.username, role="analyst", password_hash=hash_password(req.password))
    db.add(user)
    await db.commit()
    return {"username": user.username, "role": user.role}


@router.get("/overview")
async def overview(db: AsyncSession = Depends(get_db)):
    total_sessions = (await db.execute(select(func.count(HoneypotSession.session_id)))).scalar() or 0
    total_events = (await db.execute(select(func.count(InteractionRecord.id)))).scalar() or 0
    high_risk = (
        await db.execute(
            select(func.count(HoneypotSession.session_id)).where(HoneypotSession.risk_score >= 60.0)
        )
    ).scalar() or 0
    novel_sessions = (
        await db.execute(
            select(func.count(HoneypotSession.session_id)).where(HoneypotSession.novelty_score >= 0.65)
        )
    ).scalar() or 0
    devices_count = (await db.execute(select(func.count(Device.device_id)))).scalar() or 0
    incidents_count = (await db.execute(select(func.count(EndpointIncident.id)))).scalar() or 0
    malware_jobs_count = (await db.execute(select(func.count(MalwareAnalysisJob.job_id)))).scalar() or 0
    payloads_count = (await db.execute(select(func.count(PayloadRecord.sha256)))).scalar() or 0

    cat_rows = (
        await db.execute(
            select(HoneypotSession.attack_category, func.count(HoneypotSession.session_id))
            .group_by(HoneypotSession.attack_category)
        )
    ).all()

    recent_sessions = (
        await db.execute(select(HoneypotSession).order_by(desc(HoneypotSession.started_at)).limit(10))
    ).scalars().all()

    return {
        "metrics": {
            "total_sessions": total_sessions,
            "total_events": total_events,
            "high_risk_sessions": high_risk,
            "novel_sessions": novel_sessions,
            "registered_devices": devices_count,
            "endpoint_incidents": incidents_count,
            "malware_jobs": malware_jobs_count,
            "captured_payloads": payloads_count,
        },
        "category_distribution": [{"category": c, "count": n} for c, n in cat_rows],
        "recent_sessions": [
            {
                "session_id": s.session_id,
                "source_ip": s.source_ip,
                "dest_service": s.dest_service,
                "attack_category": s.attack_category,
                "severity": s.severity,
                "risk_score": s.risk_score,
                "confidence": s.confidence,
                "novelty_score": s.novelty_score,
                "event_count": s.event_count,
                "started_at": s.started_at.isoformat() if s.started_at else None,
            }
            for s in recent_sessions
        ],
    }


@router.get("/honeypot/services")
async def list_decoy_services(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(DecoyService))).scalars().all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "service_type": r.service_type,
            "personality": r.personality,
            "host": r.host,
            "port": r.port,
            "status": r.status,
            "health_status": r.health_status,
            "last_checked": r.last_checked.isoformat() if r.last_checked else None,
        }
        for r in rows
    ]


@router.post("/honeypot/services/{service_id}/{action}")
async def control_decoy_service(
    service_id: str,
    action: str,
    actor: dict = Depends(require_role("admin", "analyst")),
    db: AsyncSession = Depends(get_db),
):
    if action == "start":
        await service_manager.start_service(service_id)
    elif action == "stop":
        await service_manager.stop_service(service_id)
    else:
        raise HTTPException(status_code=400, detail="Unsupported action")
    db.add(AuditLog(actor=actor["sub"], action=f"decoy_{action}", target=service_id, detail={}))
    await db.commit()
    return {"service_id": service_id, "action": action, "status": "ok"}


@router.post("/honeypot/adapters/ingest")
async def trigger_adapter_ingest(db: AsyncSession = Depends(get_db)):
    ingested = 0
    for ad in ADAPTERS.values():
        for ev in ad.read_new_events():
            await ingest_interaction(db, ev)
            ingested += 1
    await db.commit()
    return {"ingested": ingested}


@router.get("/honeypot/sessions")
async def list_sessions(limit: int = 100, db: AsyncSession = Depends(get_db)):
    rows = (
        await db.execute(select(HoneypotSession).order_by(desc(HoneypotSession.started_at)).limit(limit))
    ).scalars().all()
    return [
        {
            "session_id": s.session_id,
            "source_ip": s.source_ip,
            "source_port": s.source_port,
            "dest_service": s.dest_service,
            "adapter": s.adapter,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "ended_at": s.ended_at.isoformat() if s.ended_at else None,
            "event_count": s.event_count,
            "attack_category": s.attack_category,
            "severity": s.severity,
            "risk_score": s.risk_score,
            "confidence": s.confidence,
            "novelty_score": s.novelty_score,
            "risk_factors": s.risk_factors,
            "risk_explanation": s.risk_explanation,
            "mitre_techniques": s.mitre_techniques,
            "behavioural_summary": s.behavioural_summary,
            "cluster_id": s.cluster_id,
        }
        for s in rows
    ]


@router.get("/honeypot/sessions/{session_id}/replay")
async def session_replay(session_id: str, db: AsyncSession = Depends(get_db)):
    replay = await build_session_replay(db, session_id)
    if replay is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return replay


@router.get("/honeypot/interactions")
async def list_interactions(limit: int = 100, db: AsyncSession = Depends(get_db)):
    rows = (
        await db.execute(select(InteractionRecord).order_by(desc(InteractionRecord.timestamp)).limit(limit))
    ).scalars().all()
    return [
        {
            "event_id": r.event_id,
            "session_id": r.session_id,
            "timestamp": r.timestamp.isoformat(),
            "source_ip": r.source_ip,
            "dest_service": r.dest_service,
            "dest_port": r.dest_port,
            "protocol": r.protocol,
            "method": r.method,
            "path": r.path,
            "auth_attempted": r.auth_attempted,
            "username_attempt": r.username_attempt,
            "secret_hmac": r.secret_hmac,
            "command": r.command,
            "response_status": r.response_status,
            "response_summary": r.response_summary,
        }
        for r in rows
    ]


@router.get("/honeypot/correlations")
async def list_correlations(db: AsyncSession = Depends(get_db)):
    rows = (
        await db.execute(
            select(HoneypotSession)
            .where(HoneypotSession.cluster_id.is_not(None))
            .order_by(desc(HoneypotSession.risk_score))
        )
    ).scalars().all()
    clusters: dict[str, list[dict[str, Any]]] = {}
    for s in rows:
        clusters.setdefault(s.cluster_id or "unknown", []).append({
            "session_id": s.session_id,
            "source_ip": s.source_ip,
            "dest_service": s.dest_service,
            "attack_category": s.attack_category,
            "risk_score": s.risk_score,
            "behavioural_summary": s.behavioural_summary,
        })
    return [{"cluster_id": cid, "sessions": items} for cid, items in clusters.items()]


@router.get("/honeypot/payloads")
async def list_payloads(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(PayloadRecord).order_by(desc(PayloadRecord.first_seen)))).scalars().all()
    return [
        {
            "sha256": p.sha256,
            "filename": p.filename,
            "size_bytes": p.size_bytes,
            "mime_type": p.mime_type,
            "source_session_id": p.source_session_id,
            "source_device_id": p.source_device_id,
            "first_seen": p.first_seen.isoformat(),
            "threat_verdict": p.threat_verdict,
            "malware_family": p.malware_family,
        }
        for p in rows
    ]


@router.post("/devices/register")
async def register_device(req: DeviceRegisterReq, db: AsyncSession = Depends(get_db)):
    token = f"pave-dev-{uuid.uuid4().hex}"
    token_hmac = redact_secret(token, "device-reg")
    existing = await db.get(Device, req.device_id)
    if existing:
        existing.hostname = req.hostname
        existing.platform = req.platform
        existing.status = "online"
        existing.last_seen = datetime.now(timezone.utc)
    else:
        db.add(Device(
            device_id=req.device_id,
            hostname=req.hostname,
            platform=req.platform,
            agent_version=req.agent_version,
            token_hmac=token_hmac,
        ))
    await db.commit()
    return {"device_id": req.device_id, "device_token": token, "status": "registered"}


@router.get("/devices")
async def list_devices(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Device).order_by(desc(Device.last_seen)))).scalars().all()
    return [
        {
            "device_id": d.device_id,
            "hostname": d.hostname,
            "platform": d.platform,
            "agent_version": d.agent_version,
            "status": d.status,
            "last_seen": d.last_seen.isoformat(),
        }
        for d in rows
    ]


@router.post("/endpoints/report")
async def report_endpoint_incident(report: EndpointDetectionReport, db: AsyncSession = Depends(get_db)):
    inc_id = f"inc-{uuid.uuid4().hex[:12]}"
    inc = EndpointIncident(
        id=inc_id,
        device_id=report.device_id,
        hostname=report.hostname,
        platform=report.platform,
        rule_id=report.rule_id,
        process_name=report.process_name,
        pid=report.pid,
        file_path=report.file_path,
        file_sha256=report.file_sha256,
        network_dest=report.network_dest,
        confidence=report.confidence,
        containment_action=report.containment_action,
        containment_status=report.containment_status.value,
        containment_detail=report.containment_detail,
        chain_of_custody=report.evidence,
    )
    db.add(inc)
    await emit_notification(
        db,
        title=f"Endpoint Threat Detected ({report.rule_id})",
        message=f"Device {report.hostname} ({report.platform}): containment={report.containment_status.value}",
        severity="high" if report.confidence >= 0.7 else "medium",
        category="endpoint",
        source_id=inc_id,
    )
    await db.commit()
    await live_hub.broadcast("endpoint_incident", {"id": inc_id, "device_id": report.device_id, "status": report.containment_status.value})
    return {"incident_id": inc_id, "status": "recorded"}


@router.get("/endpoints/incidents")
async def list_endpoint_incidents(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(EndpointIncident).order_by(desc(EndpointIncident.created_at)))).scalars().all()
    return [
        {
            "id": i.id,
            "device_id": i.device_id,
            "hostname": i.hostname,
            "platform": i.platform,
            "rule_id": i.rule_id,
            "process_name": i.process_name,
            "pid": i.pid,
            "file_path": i.file_path,
            "file_sha256": i.file_sha256,
            "network_dest": i.network_dest,
            "confidence": i.confidence,
            "containment_action": i.containment_action,
            "containment_status": i.containment_status,
            "containment_detail": i.containment_detail,
            "chain_of_custody": i.chain_of_custody,
            "created_at": i.created_at.isoformat(),
        }
        for i in rows
    ]


@router.post("/malware/upload")
async def upload_malware_sample(
    file: UploadFile = File(...),
    consent_granted: bool = Form(default=False),
    expected_sha256: str | None = Form(default=None),
    device_id: str | None = Form(default=None),
    db: AsyncSession = Depends(get_db),
):
    data = await file.read()
    try:
        sha256, enc_path, file_type = intake_sample(
            data=data,
            filename=file.filename or "sample.bin",
            consent_granted=consent_granted,
            expected_sha256=expected_sha256,
        )
    except IntakeValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not await db.get(PayloadRecord, sha256):
        db.add(PayloadRecord(
            sha256=sha256,
            filename=file.filename or "sample.bin",
            size_bytes=len(data),
            source_device_id=device_id,
            encrypted_blob_path=str(enc_path),
        ))

    static_rep = analyze_sample_static(data, file.filename or "sample.bin")
    dynamic_rep = run_disposable_dynamic_analysis(sha256, static_rep)
    re_rep = extract_re_findings(static_rep)
    remediation = generate_remediation(static_rep, re_rep)

    job_id = f"job-{uuid.uuid4().hex[:12]}"
    job = MalwareAnalysisJob(
        job_id=job_id,
        sha256=sha256,
        filename=file.filename or "sample.bin",
        file_type=file_type,
        device_id=device_id,
        consent_granted=consent_granted,
        status="completed_static_re",
        static_report=static_rep,
        dynamic_report=dynamic_rep,
        re_report=re_rep,
        verdict=static_rep.get("verdict", "unknown"),
        remediation_steps=remediation,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(job)
    await emit_notification(
        db,
        title=f"Malware Analysis Complete ({job.verdict})",
        message=f"Sample {file.filename} ({sha256[:12]}...) analyzed in Zone C lab.",
        severity="high" if "suspicious" in job.verdict else "info",
        category="malware_lab",
        source_id=job_id,
    )
    await db.commit()
    return {
        "job_id": job_id,
        "sha256": sha256,
        "verdict": job.verdict,
        "static_report": static_rep,
        "dynamic_report": dynamic_rep,
        "re_report": re_rep,
        "remediation_steps": remediation,
    }


@router.get("/malware/jobs")
async def list_malware_jobs(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(MalwareAnalysisJob).order_by(desc(MalwareAnalysisJob.created_at)))).scalars().all()
    return [
        {
            "job_id": j.job_id,
            "sha256": j.sha256,
            "filename": j.filename,
            "file_type": j.file_type,
            "device_id": j.device_id,
            "consent_granted": j.consent_granted,
            "status": j.status,
            "verdict": j.verdict,
            "static_report": j.static_report,
            "dynamic_report": j.dynamic_report,
            "re_report": j.re_report,
            "remediation_steps": j.remediation_steps,
            "created_at": j.created_at.isoformat(),
        }
        for j in rows
    ]


@router.get("/threat-intel")
async def list_threat_intel(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(ThreatIndicator).order_by(desc(ThreatIndicator.last_seen)))).scalars().all()
    return [
        {
            "id": t.id,
            "ioc_type": t.ioc_type,
            "value": t.value,
            "source": t.source,
            "confidence": t.confidence,
            "malware_family": t.malware_family,
            "first_seen": t.first_seen.isoformat(),
            "last_seen": t.last_seen.isoformat(),
        }
        for t in rows
    ]


@router.post("/threat-intel")
async def add_threat_intel(req: ThreatIndicatorReq, db: AsyncSession = Depends(get_db)):
    ind = ThreatIndicator(
        ioc_type=req.ioc_type,
        value=req.value,
        source=req.source,
        confidence=req.confidence,
        malware_family=req.malware_family,
    )
    db.add(ind)
    await db.commit()
    return {"id": ind.id, "status": "added"}


@router.get("/notifications")
async def list_notifications(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(NotificationRecord).order_by(desc(NotificationRecord.created_at)).limit(100))).scalars().all()
    return [
        {
            "id": n.id,
            "title": n.title,
            "message": n.message,
            "severity": n.severity,
            "category": n.category,
            "source_id": n.source_id,
            "read": n.read,
            "created_at": n.created_at.isoformat(),
        }
        for n in rows
    ]


@router.get("/audit-logs")
async def list_audit_logs(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(100))).scalars().all()
    return [
        {
            "id": a.id,
            "actor": a.actor,
            "action": a.action,
            "target": a.target,
            "detail": a.detail,
            "timestamp": a.timestamp.isoformat(),
        }
        for a in rows
    ]


@router.get("/policies")
async def list_policies(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Policy))).scalars().all()
    return [{"id": p.id, "name": p.name, "version": p.version, "rules": p.rules} for p in rows]


@router.websocket("/ws/live")
async def ws_live(ws: WebSocket):
    await live_hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        await live_hub.disconnect(ws)

