"""SQLAlchemy 2.x ORM models mirroring docs/architecture.md's data model.

Tables: events, sessions, classifications, risk_scores, campaigns.
`classifications`, `risk_scores`, and `campaigns` are defined here (and
created by migration) so Phase 1's schema is real and complete, even
though they are only populated starting in later phases.
"""

from __future__ import annotations

from sqlalchemy import BigInteger, Boolean, Float, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from server.database import Base


class EventRow(Base):
    """One row per attacker interaction. `event_id` is the primary key,
    which is how idempotent consumption is implemented: duplicate
    deliveries of the same event are upserted with ON CONFLICT DO NOTHING.
    """

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    session_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    service: Mapped[str] = mapped_column(Text, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload_hash: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload_preview: Mapped[str] = mapped_column(Text, nullable=False, default="")
    features: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    labels: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    ingest_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class SessionRow(Base):
    """Groups events from the same attacker interaction window."""

    __tablename__ = "sessions"

    session_id: Mapped[str] = mapped_column(String, primary_key=True)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_seen_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    service_set: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="open")
    # Phase 4: reverse lookup to the CampaignRow this session was
    # clustered into (see analysis/behaviour/clustering.py). NULL means
    # either not yet clustered, or clustered as HDBSCAN noise (-1).
    campaign_id: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True, default=None
    )


class ClassificationRow(Base):
    """Attack-type classification per session (filled by later phases)."""

    __tablename__ = "classifications"

    classification_id: Mapped[str] = mapped_column(String, primary_key=True)
    session_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    attack_type: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    rule_hits: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    model_version: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # Phase 4: ML novelty-detector output attached to this session's
    # classification (see analysis/novelty/detector.py). Shape:
    # {"anomaly_score": float, "is_novel": bool, "previously_unseen": bool,
    #  "top_contributing_features": [str, ...], "scored_ts_ns": int}.
    # Empty dict until a novelty pipeline run has scored this session.
    novelty: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class RiskScoreRow(Base):
    """Per-session risk score (filled by later phases)."""

    __tablename__ = "risk_scores"

    risk_score_id: Mapped[str] = mapped_column(String, primary_key=True)
    session_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    contributing_factors: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)


class CampaignRow(Base):
    """Cross-session clustering of related activity (filled by later phases)."""

    __tablename__ = "campaigns"

    campaign_id: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    session_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    first_seen_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_seen_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    pattern_summary: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    novelty_flag: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class SampleRow(Base):
    """Durable registry of consented APK samples keyed by unique SHA-256."""

    __tablename__ = "samples"

    sample_id: Mapped[str] = mapped_column(String, primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    consent_granted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consent_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    storage_ref: Mapped[str] = mapped_column(Text, nullable=False)
    static_result: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    dynamic_result: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)


class AnalysisJobRow(Base):
    """Durable async analysis job tracking static & dynamic APK execution."""

    __tablename__ = "analysis_jobs"

    job_id: Mapped[str] = mapped_column(String, primary_key=True)
    sample_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    job_type: Mapped[str] = mapped_column(Text, nullable=False, default="apk_full")
    status: Mapped[str] = mapped_column(Text, nullable=False, default="queued", index=True)
    error_detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)


class DeviceRow(Base):
    """Registered Android Guard device identity and capability policy."""

    __tablename__ = "devices"

    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    device_name: Mapped[str] = mapped_column(Text, nullable=False)
    android_version: Mapped[str] = mapped_column(Text, nullable=False, default="")
    privilege_tier: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_mode: Mapped[str] = mapped_column(Text, nullable=False, default="OBSERVE")
    registered_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_seen_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)


class UsedNonceRow(Base):
    """Persistent Ed25519 command nonces preventing replay across restarts."""

    __tablename__ = "used_nonces"

    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    exp_ts: Mapped[int] = mapped_column(BigInteger, nullable=False)
    used_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)


class AuditLogRow(Base):
    """Append-only control-plane security and consent audit log."""

    __tablename__ = "audit_logs"

    audit_id: Mapped[str] = mapped_column(String, primary_key=True)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False, default="")
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_ts_ns: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
