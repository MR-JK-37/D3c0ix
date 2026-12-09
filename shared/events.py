"""D3c0ix Event schema.

The `Event` model is the single structured unit of capture for every
attacker interaction with a decoy service (portal, api, adb, dns, tcp).
It is an append-only, versioned record (see `schema_version`) that is
published to Redis Streams by decoy services and persisted into the
`events` table (see `docs/architecture.md`) by the ingest consumer.
"""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from typing import Any

from pydantic import BaseModel, Field

# Current schema version for the Event model. Bump this whenever a
# backwards-incompatible change is made to the shape of the event record;
# consumers can branch on this value to support multiple versions.
CURRENT_SCHEMA_VERSION = 1

# Maximum length of a redacted payload preview.
PAYLOAD_PREVIEW_MAX_LEN = 256

# Patterns that look like secrets/tokens and should never appear verbatim
# in a payload preview: long hex strings, long base64-ish strings, and
# JWT-like three-part base64url tokens.
_JWT_PATTERN = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_HEX_TOKEN_PATTERN = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_BASE64_TOKEN_PATTERN = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
_GENERIC_LONG_TOKEN_PATTERN = re.compile(r"\b[A-Za-z0-9_\-]{32,}\b")


def redact_payload(raw: str, max_len: int = PAYLOAD_PREVIEW_MAX_LEN) -> str:
    """Return a redaction-safe, truncated preview of a raw payload string.

    Masks anything that looks like a secret/token (JWT-like strings, long
    hex blobs, long base64 blobs, or other long opaque alphanumeric tokens)
    with a fixed-width placeholder, then truncates the result to `max_len`
    characters. This is a defensive heuristic, not a guarantee of complete
    secret detection — it is meant to keep obviously secret-shaped data out
    of stored previews.
    """
    if raw is None:
        return ""

    redacted = raw
    for pattern in (
        _JWT_PATTERN,
        _HEX_TOKEN_PATTERN,
        _BASE64_TOKEN_PATTERN,
        _GENERIC_LONG_TOKEN_PATTERN,
    ):
        redacted = pattern.sub("[REDACTED]", redacted)

    if len(redacted) > max_len:
        redacted = redacted[: max_len - len("...[truncated]")] + "...[truncated]"

    return redacted


def hash_payload(raw: str) -> str:
    """Deterministic sha256 hex digest of a raw payload string."""
    return hashlib.sha256((raw or "").encode("utf-8")).hexdigest()


class Event(BaseModel):
    """A single structured attacker-interaction record.

    Mirrors the `events` table defined in docs/architecture.md and the
    `Event` schema in server/openapi.yaml.
    """

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: int = Field(default=CURRENT_SCHEMA_VERSION)
    ts_ns: int = Field(default_factory=lambda: time.time_ns())
    session_id: str
    source: str
    service: str
    action: str
    target: str = ""
    payload_hash: str = ""
    payload_preview: str = ""
    features: dict[str, float | int | str] = Field(default_factory=dict)
    labels: dict[str, str] = Field(default_factory=dict)
    ingest_latency_ms: float = 0.0

    @classmethod
    def from_raw_payload(
        cls,
        *,
        session_id: str,
        source: str,
        service: str,
        action: str,
        target: str = "",
        raw_payload: str = "",
        features: dict[str, float | int | str] | None = None,
        labels: dict[str, str] | None = None,
        ingest_latency_ms: float = 0.0,
        **extra: Any,
    ) -> "Event":
        """Construct an Event, computing `payload_hash`/`payload_preview`
        from a raw payload string via sha256 + the redaction helper.
        """
        return cls(
            session_id=session_id,
            source=source,
            service=service,
            action=action,
            target=target,
            payload_hash=hash_payload(raw_payload),
            payload_preview=redact_payload(raw_payload),
            features=features or {},
            labels=labels or {},
            ingest_latency_ms=ingest_latency_ms,
            **extra,
        )
