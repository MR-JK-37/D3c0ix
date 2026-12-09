"""Real-time Event Collector: persists interactions and runs Behavioural Intelligence."""
from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import HoneypotSession, InteractionRecord, ThreatIndicator
from backend.notifications import emit_notification, live_hub
from intelligence.anomaly import novelty_detector
from intelligence.behavioural import extract_session_features
from intelligence.classification import classify_session
from intelligence.correlation import SessionFingerprint, correlate_session
from intelligence.risk_scoring import compute_risk_score
from shared.schemas import AttackCategory, InteractionEvent, SeverityLevel


def _record_to_event(rec: InteractionRecord) -> InteractionEvent:
    return InteractionEvent(
        event_id=rec.event_id,
        timestamp=rec.timestamp if rec.timestamp.tzinfo else rec.timestamp.replace(tzinfo=timezone.utc),
        session_id=rec.session_id,
        source_ip=rec.source_ip,
        dest_service=rec.dest_service,
        dest_port=rec.dest_port,
        protocol=rec.protocol,
        method=rec.method,
        path=rec.path,
        headers=rec.headers or {},
        body_metadata=rec.body_metadata or {},
        auth_attempted=rec.auth_attempted,
        auth_success=rec.auth_success,
        username_attempt=rec.username_attempt,
        secret_hmac=rec.secret_hmac,
        command=rec.command,
        payload_sha256=rec.payload_sha256,
        response_status=rec.response_status,
        response_summary=rec.response_summary,
    )


async def ingest_interaction(db: AsyncSession, event: InteractionEvent) -> HoneypotSession:
    """Persist an InteractionEvent, update session intelligence, and broadcast live."""
    sess_res = await db.execute(select(HoneypotSession).where(HoneypotSession.session_id == event.session_id))
    sess = sess_res.scalar_one_or_none()
    if sess is None:
        sess = HoneypotSession(
            session_id=event.session_id,
            source_ip=event.source_ip,
            source_port=event.source_port,
            dest_service=event.dest_service,
            adapter=event.adapter,
            started_at=event.timestamp,
        )
        db.add(sess)
        await db.flush()

    rec = InteractionRecord(
        event_id=event.event_id,
        session_id=event.session_id,
        timestamp=event.timestamp,
        source_ip=event.source_ip,
        dest_service=event.dest_service,
        dest_port=event.dest_port,
        protocol=event.protocol,
        method=event.method,
        path=event.path,
        headers=event.headers,
        body_metadata=event.body_metadata,
        auth_attempted=event.auth_attempted,
        auth_success=event.auth_success,
        username_attempt=event.username_attempt,
        secret_hmac=event.secret_hmac,
        command=event.command,
        payload_sha256=event.payload_sha256,
        response_status=event.response_status,
        response_summary=event.response_summary,
    )
    db.add(rec)
    await db.flush()

    # Load all events for this session to compute behavioural intelligence
    ev_rows = (
        await db.execute(
            select(InteractionRecord)
            .where(InteractionRecord.session_id == event.session_id)
            .order_by(InteractionRecord.timestamp.asc())
        )
    ).scalars().all()
    session_events = [_record_to_event(r) for r in ev_rows]

    features = extract_session_features(session_events)
    novelty = novelty_detector.score(features)
    classification = classify_session(features, is_novel=novelty.is_novel)

    # Check Threat Intel match on source IP or payload hash
    ti_q = select(ThreatIndicator).where(
        ThreatIndicator.value.in_([v for v in [event.source_ip, event.payload_sha256] if v])
    )
    ti_match = (await db.execute(ti_q)).scalar_one_or_none() is not None

    # Cross-session correlation against recent sessions
    target_fp = SessionFingerprint(
        session_id=event.session_id,
        source_ip=event.source_ip,
        dest_service=event.dest_service,
        usernames={e.username_attempt for e in session_events if e.username_attempt},
        secret_hmacs={e.secret_hmac for e in session_events if e.secret_hmac},
        payload_hashes={e.payload_sha256 for e in session_events if e.payload_sha256},
        path_sequence=tuple(e.path for e in session_events if e.path),
        commands=tuple(e.command for e in session_events if e.command),
        attack_category=classification.category.value,
    )

    recent_sessions = (
        await db.execute(
            select(HoneypotSession)
            .where(HoneypotSession.session_id != event.session_id)
            .order_by(HoneypotSession.started_at.desc())
            .limit(30)
        )
    ).scalars().all()

    peer_fps: list[SessionFingerprint] = []
    if recent_sessions:
        peer_ids = [p.session_id for p in recent_sessions]
        peer_events_rows = (
            await db.execute(
                select(InteractionRecord).where(InteractionRecord.session_id.in_(peer_ids))
            )
        ).scalars().all()
        by_sid: dict[str, list[InteractionRecord]] = {}
        for r in peer_events_rows:
            by_sid.setdefault(r.session_id, []).append(r)
        for p in recent_sessions:
            pevs = by_sid.get(p.session_id, [])
            peer_fps.append(
                SessionFingerprint(
                    session_id=p.session_id,
                    source_ip=p.source_ip,
                    dest_service=p.dest_service,
                    usernames={e.username_attempt for e in pevs if e.username_attempt},
                    secret_hmacs={e.secret_hmac for e in pevs if e.secret_hmac},
                    payload_hashes={e.payload_sha256 for e in pevs if e.payload_sha256},
                    path_sequence=tuple(e.path for e in pevs if e.path),
                    commands=tuple(e.command for e in pevs if e.command),
                    attack_category=p.attack_category,
                )
            )

    corr = correlate_session(target_fp, peer_fps)
    risk = compute_risk_score(
        features=features,
        classification=classification,
        novelty_score=novelty.novelty_score,
        correlation_confidence=corr.correlation_confidence,
        threat_intel_match=ti_match,
    )

    sess.event_count = len(session_events)
    sess.ended_at = event.timestamp
    sess.attack_category = classification.category.value
    sess.severity = risk.severity.value
    sess.risk_score = risk.risk_score
    sess.confidence = risk.confidence
    sess.novelty_score = novelty.novelty_score
    sess.risk_factors = [f.model_dump() for f in risk.factors]
    sess.risk_explanation = risk.explanation
    sess.mitre_techniques = classification.mitre_techniques
    sess.cluster_id = corr.cluster_id
    sess.behavioural_summary = (
        f"Category: {classification.category.value} (conf {classification.confidence:.2f}). "
        f"Signals: {', '.join(features.signals) if features.signals else 'None'}. "
        + (f"Novelty: {'; '.join(novelty.feature_explanations)}. " if novelty.is_novel else "")
        + (f"Correlated ({corr.correlation_confidence:.2f}): {'; '.join(corr.reasons)}." if corr.matched_sessions else "")
    )
    if event.termination_reason:
        sess.termination_reason = event.termination_reason

    await db.flush()

    await live_hub.broadcast(
        "honeypot_event",
        {
            "event_id": event.event_id,
            "session_id": event.session_id,
            "source_ip": event.source_ip,
            "dest_service": event.dest_service,
            "method": event.method,
            "path": event.path,
            "command": event.command,
            "attack_category": sess.attack_category,
            "severity": sess.severity,
            "risk_score": sess.risk_score,
            "timestamp": event.timestamp.isoformat(),
        },
    )

    if risk.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL) and sess.event_count in (1, 5, 10):
        await emit_notification(
            db,
            title=f"High-Risk Honeypot Activity ({sess.attack_category})",
            message=f"Session {sess.session_id} from {sess.source_ip} scored {sess.risk_score:.1f}/100 on {sess.dest_service}.",
            severity=sess.severity,
            category="honeypot",
            source_id=sess.session_id,
        )

    return sess

