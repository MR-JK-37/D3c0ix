"""Pure unit tests for the Event model and redaction helpers. No infra needed."""

from __future__ import annotations

import uuid

from shared.events import Event, hash_payload, redact_payload


def test_payload_hash_is_deterministic_sha256() -> None:
    raw = "some raw attacker payload: GET /admin HTTP/1.1"
    h1 = hash_payload(raw)
    h2 = hash_payload(raw)
    assert h1 == h2
    assert len(h1) == 64  # sha256 hex digest length
    assert all(c in "0123456789abcdef" for c in h1)

    # Different input produces a different hash.
    assert hash_payload(raw + "x") != h1


def test_payload_hash_matches_hashlib_directly() -> None:
    import hashlib

    raw = "login attempt: user=admin&pass=hunter2"
    expected = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    assert hash_payload(raw) == expected


def test_redact_payload_masks_long_hex_token() -> None:
    secret_hex = "a" * 48  # looks like a long hex token / API key
    raw = f"Authorization: Bearer {secret_hex}"
    preview = redact_payload(raw)
    assert secret_hex not in preview
    assert "[REDACTED]" in preview


def test_redact_payload_masks_jwt_like_string() -> None:
    header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0"
    sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    jwt = f"{header}.{payload}.{sig}"
    raw = f"Cookie: session={jwt}; path=/"
    preview = redact_payload(raw)
    assert jwt not in preview
    assert header not in preview
    assert payload not in preview
    assert sig not in preview


def test_redact_payload_truncates_long_payloads() -> None:
    raw = "GET /index.html HTTP/1.1 " * 50  # long, but not a single token
    preview = redact_payload(raw, max_len=256)
    assert len(preview) <= 256
    assert preview.endswith("...[truncated]")


def test_redact_payload_handles_empty_and_none() -> None:
    assert redact_payload("") == ""
    assert redact_payload(None) == ""


def test_event_from_raw_payload_computes_hash_and_preview() -> None:
    secret = "deadbeef" * 6  # 48 hex chars
    raw_payload = f"POST /api/login token={secret} user=root"
    event = Event.from_raw_payload(
        session_id=str(uuid.uuid4()),
        source="203.0.113.5",
        service="api",
        action="login_attempt",
        target="/api/login",
        raw_payload=raw_payload,
    )

    assert event.payload_hash == hash_payload(raw_payload)
    assert secret not in event.payload_preview
    assert "[REDACTED]" in event.payload_preview
    assert isinstance(event.event_id, str)
    # event_id should be a valid UUID string
    uuid.UUID(event.event_id)
    assert event.schema_version == 1
    assert event.ingest_latency_ms == 0.0


def test_event_defaults_are_sensible() -> None:
    event = Event(session_id="s1", source="1.2.3.4", service="tcp", action="connect")
    assert event.target == ""
    assert event.features == {}
    assert event.labels == {}
    assert event.payload_hash == ""
    assert event.payload_preview == ""
    assert event.ts_ns > 0


def test_event_round_trips_through_json() -> None:
    event = Event.from_raw_payload(
        session_id=str(uuid.uuid4()),
        source="198.51.100.9",
        service="dns",
        action="dns_query",
        target="evil.example.com",
        raw_payload="A? evil.example.com",
        features={"query_len": 20, "entropy": 3.14, "label": "typical"},
        labels={"rule": "none"},
        ingest_latency_ms=12.5,
    )
    dumped = event.model_dump_json()
    restored = Event.model_validate_json(dumped)
    assert restored == event
