"""Pydantic v2 response schemas for the D3c0ix Read API.

Matches `server/openapi.yaml` and exposes additional dashboard-friendly
fields (`campaign_id`, `novelty`, `overview` summary, and live event feed).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    session_id: str
    source: str
    first_seen_ts_ns: int
    last_seen_ts_ns: int
    service_set: list[str]
    event_count: int
    status: str
    campaign_id: str | None = None


class SessionListOut(BaseModel):
    items: list[SessionOut]
    total: int


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    schema_version: int = 1
    ts_ns: int
    session_id: str
    source: str
    service: str
    action: str
    target: str = ""
    payload_hash: str = ""
    payload_preview: str = ""
    features: dict[str, Any] = Field(default_factory=dict)
    labels: dict[str, Any] = Field(default_factory=dict)
    ingest_latency_ms: float = 0.0


class EventListOut(BaseModel):
    items: list[EventOut]
    total: int


class RiskScoreOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    risk_score_id: str
    session_id: str
    score: float
    severity: str
    contributing_factors: dict[str, Any] = Field(default_factory=dict)
    created_ts_ns: int


class ClassificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    classification_id: str
    session_id: str
    attack_type: str
    confidence: float
    rule_hits: dict[str, Any] = Field(default_factory=dict)
    model_version: str = ""
    created_ts_ns: int
    novelty: dict[str, Any] = Field(default_factory=dict)


class CampaignOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    campaign_id: str
    name: str
    session_ids: list[str]
    first_seen_ts_ns: int
    last_seen_ts_ns: int
    pattern_summary: dict[str, Any] = Field(default_factory=dict)
    novelty_flag: bool


class CampaignListOut(BaseModel):
    items: list[CampaignOut]
    total: int


class Ps03MetricsOut(BaseModel):
    window_start_ts_ns: int
    window_end_ts_ns: int
    total_sessions: int
    classified_sessions: int
    total_events: int
    total_campaigns: int
    novel_sessions: int
    honeytoken_events: int
    average_ingest_latency_ms: float
    processing_throughput_eps: float
    risk_band_counts: dict[str, int] = Field(default_factory=dict)
    attack_category_counts: dict[str, int] = Field(default_factory=dict)
    service_event_counts: dict[str, int] = Field(default_factory=dict)


class EnrichedSessionOut(BaseModel):
    session: SessionOut
    classification: ClassificationOut | None = None
    risk_score: RiskScoreOut | None = None

