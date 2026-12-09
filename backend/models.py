"""SQLAlchemy ORM models for PAVE Control Plane (Zone D)."""
from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column
from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    role: Mapped[str] = mapped_column(String(32), default="analyst")  # admin, analyst, viewer
    password_hash: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Device(Base):
    __tablename__ = "devices"
    device_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128))
    platform: Mapped[str] = mapped_column(String(32))  # linux, android, windows
    agent_version: Mapped[str] = mapped_column(String(32), default="0.1.0")
    status: Mapped[str] = mapped_column(String(32), default="online")
    token_hmac: Mapped[str] = mapped_column(String(128))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    rules: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DecoyService(Base):
    __tablename__ = "decoy_services"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    service_type: Mapped[str] = mapped_column(String(64))  # web_login, rest_api, ssh_cowrie, opencanary, dionaea, db_decoy
    personality: Mapped[str] = mapped_column(String(64), default="ubuntu-enterprise-web")
    host: Mapped[str] = mapped_column(String(64), default="127.0.0.1")
    port: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), default="running")
    health_status: Mapped[str] = mapped_column(String(32), default="healthy")
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    last_checked: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class HoneypotSession(Base):
    __tablename__ = "honeypot_sessions"
    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dest_service: Mapped[str] = mapped_column(String(64), index=True)
    adapter: Mapped[str] = mapped_column(String(64), default="pave-native")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    attack_category: Mapped[str] = mapped_column(String(128), default="Reconnaissance")
    severity: Mapped[str] = mapped_column(String(16), default="info")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    novelty_score: Mapped[float] = mapped_column(Float, default=0.0)
    risk_factors: Mapped[list] = mapped_column(JSON, default=list)
    risk_explanation: Mapped[str] = mapped_column(Text, default="")
    mitre_techniques: Mapped[list] = mapped_column(JSON, default=list)
    behavioural_summary: Mapped[str] = mapped_column(Text, default="")
    cluster_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    termination_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)


class InteractionRecord(Base):
    __tablename__ = "interactions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    session_id: Mapped[str] = mapped_column(String(64), ForeignKey("honeypot_sessions.session_id"), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    dest_service: Mapped[str] = mapped_column(String(64))
    dest_port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(16))
    method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    headers: Mapped[dict] = mapped_column(JSON, default=dict)
    body_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    auth_attempted: Mapped[bool] = mapped_column(Boolean, default=False)
    auth_success: Mapped[bool] = mapped_column(Boolean, default=False)
    username_attempt: Mapped[str | None] = mapped_column(String(128), nullable=True)
    secret_hmac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    command: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_summary: Mapped[str | None] = mapped_column(String(256), nullable=True)


class PayloadRecord(Base):
    __tablename__ = "payloads"
    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    filename: Mapped[str] = mapped_column(String(256))
    size_bytes: Mapped[int] = mapped_column(Integer)
    mime_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream")
    source_session_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_device_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    encrypted_blob_path: Mapped[str] = mapped_column(String(512))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    threat_verdict: Mapped[str] = mapped_column(String(32), default="pending")
    malware_family: Mapped[str | None] = mapped_column(String(128), nullable=True)


class EndpointIncident(Base):
    __tablename__ = "endpoint_incidents"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), index=True)
    hostname: Mapped[str] = mapped_column(String(128))
    platform: Mapped[str] = mapped_column(String(32))
    rule_id: Mapped[str] = mapped_column(String(64))
    process_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    file_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    network_dest: Mapped[str | None] = mapped_column(String(256), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    containment_action: Mapped[str | None] = mapped_column(String(64), nullable=True)
    containment_status: Mapped[str] = mapped_column(String(32), default="pending")
    containment_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    chain_of_custody: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MalwareAnalysisJob(Base):
    __tablename__ = "malware_jobs"
    job_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    filename: Mapped[str] = mapped_column(String(256))
    file_type: Mapped[str] = mapped_column(String(32), default="apk")
    device_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    consent_granted: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="queued")
    static_report: Mapped[dict] = mapped_column(JSON, default=dict)
    dynamic_report: Mapped[dict] = mapped_column(JSON, default=dict)
    re_report: Mapped[dict] = mapped_column(JSON, default=dict)
    verdict: Mapped[str] = mapped_column(String(32), default="pending")
    malware_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    remediation_steps: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_type: Mapped[str] = mapped_column(String(32), index=True)  # sha256, ip, domain, url
    value: Mapped[str] = mapped_column(String(512), index=True)
    source: Mapped[str] = mapped_column(String(64), default="local")
    confidence: Mapped[float] = mapped_column(Float, default=0.8)
    malware_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class NotificationRecord(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(256))
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    category: Mapped[str] = mapped_column(String(64), default="system")
    source_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    read: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(128))
    target: Mapped[str] = mapped_column(String(256))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

