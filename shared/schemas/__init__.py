"""Shared Pydantic event and domain contracts across PAVE zones."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class AttackCategory(str, Enum):
    RECONNAISSANCE = "Reconnaissance"
    PORT_SCANNING = "Port scanning"
    SERVICE_ENUMERATION = "Service enumeration"
    BRUTE_FORCE = "Brute force"
    PASSWORD_SPRAYING = "Password spraying"
    WEB_EXPLOITATION = "Web exploitation attempts"
    API_ABUSE = "API abuse"
    AUTH_BYPASS = "Authentication bypass attempts"
    COMMAND_INJECTION = "Command injection attempts"
    SQL_INJECTION = "SQL injection attempts"
    PATH_TRAVERSAL = "Path traversal"
    RCE_ATTEMPT = "Remote code execution attempts"
    MALWARE_DELIVERY = "Malware delivery"
    SUSPICIOUS_UPLOAD = "Suspicious file upload"
    BOT_ACTIVITY = "Bot activity"
    C2_COMMUNICATION = "Command-and-control-like communication"
    LATERAL_MOVEMENT = "Lateral movement indicators"
    UNKNOWN_BEHAVIOUR = "Unknown or previously unseen behaviour"
    BENIGN = "Benign"


class SeverityLevel(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InteractionEvent(BaseModel):
    """Normalized honeypot interaction event (PAVE-02)."""

    event_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    session_id: str
    source_ip: str
    source_port: int | None = None
    dest_service: str
    dest_port: int
    protocol: str
    method: str | None = None
    path: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body_metadata: dict[str, Any] = Field(default_factory=dict)
    auth_attempted: bool = False
    auth_success: bool = False
    username_attempt: str | None = None
    secret_hmac: str | None = None
    command: str | None = None
    uploaded_file: str | None = None
    downloaded_payload: str | None = None
    payload_sha256: str | None = None
    response_status: int | None = None
    response_summary: str | None = None
    termination_reason: str | None = None
    adapter: str = "pave-native"


class ClassificationResult(BaseModel):
    category: AttackCategory
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)


class RiskFactor(BaseModel):
    name: str
    contribution: float
    detail: str


class RiskScoreBreakdown(BaseModel):
    """Explainable risk score separating risk, severity, and confidence (PAVE-07)."""

    risk_score: float = Field(ge=0.0, le=100.0)
    severity: SeverityLevel
    confidence: float = Field(ge=0.0, le=1.0)
    novelty_score: float = Field(ge=0.0, le=1.0, default=0.0)
    factors: list[RiskFactor] = Field(default_factory=list)
    explanation: str


class ContainmentStatus(str, Enum):
    PENDING = "pending"
    APPLIED = "applied"
    VERIFIED = "verified"
    FAILED = "failed"
    RESTORED = "restored"


class EndpointDetectionReport(BaseModel):
    device_id: str
    hostname: str
    platform: str
    process_name: str | None = None
    pid: int | None = None
    executable_path: str | None = None
    file_path: str | None = None
    file_sha256: str | None = None
    network_dest: str | None = None
    rule_id: str
    confidence: float = Field(ge=0.0, le=1.0)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    evidence: dict[str, Any] = Field(default_factory=dict)
    containment_action: str | None = None
    containment_status: ContainmentStatus = ContainmentStatus.PENDING
    containment_detail: str | None = None

