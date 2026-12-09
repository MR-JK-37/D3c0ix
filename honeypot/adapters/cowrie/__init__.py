"""Cowrie SSH/Telnet Honeypot Adapter (BSD-3-Clause)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from backend.config import settings
from honeypot.adapters.base import HoneypotAdapter
from shared.cryptography import redact_secret
from shared.schemas import InteractionEvent


class CowrieAdapter(HoneypotAdapter):
    name = "cowrie"
    version = "2.6.0-adapter"
    license = "BSD-3-Clause"
    security_limitations = [
        "Runs in an isolated worker container with read-only log export.",
        "Downloaded files remain in isolated Cowrie volume; never exposed directly to host or backend execution.",
        "Plaintext passwords are HMAC-redacted on ingestion.",
    ]

    def __init__(self, log_path: Path | None = None) -> None:
        super().__init__(log_path or settings.cowrie_json_log)

    def parse_line(self, raw_line: str) -> InteractionEvent | None:
        if not raw_line:
            return None
        try:
            data = json.loads(raw_line)
        except json.JSONDecodeError:
            return None

        eventid = str(data.get("eventid", ""))
        if not eventid.startswith("cowrie."):
            return None

        sid = f"cowrie-{data.get('session', uuid.uuid4().hex[:8])}"
        src_ip = str(data.get("src_ip", "0.0.0.0"))
        src_port = data.get("src_port")
        dst_port = int(data.get("dst_port", 2222))
        protocol = "TELNET" if dst_port in (23, 2223) else "SSH"

        ts_raw = data.get("timestamp")
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")) if ts_raw else datetime.now(timezone.utc)
        except Exception:
            ts = datetime.now(timezone.utc)

        auth_attempted = eventid in ("cowrie.login.failed", "cowrie.login.success")
        auth_success = eventid == "cowrie.login.success"
        username = data.get("username")
        password = data.get("password")
        command = data.get("input") if eventid == "cowrie.command.input" else None
        dl_url = data.get("url") if eventid == "cowrie.session.file_download" else None
        shasum = data.get("shasum") if eventid in ("cowrie.session.file_download", "cowrie.session.file_upload") else None
        term_reason = "session_closed" if eventid == "cowrie.session.closed" else None

        return InteractionEvent(
            event_id=f"cow-{uuid.uuid4().hex[:12]}",
            timestamp=ts,
            session_id=sid,
            source_ip=src_ip,
            source_port=int(src_port) if src_port is not None else None,
            dest_service=f"cowrie-{protocol.lower()}",
            dest_port=dst_port,
            protocol=protocol,
            auth_attempted=auth_attempted,
            auth_success=auth_success,
            username_attempt=str(username)[:128] if username else None,
            secret_hmac=redact_secret(str(password), settings.redaction_salt) if password else None,
            command=str(command)[:512] if command else None,
            downloaded_payload=str(dl_url)[:512] if dl_url else None,
            payload_sha256=str(shasum) if shasum else None,
            response_summary=f"Cowrie event: {eventid}",
            termination_reason=term_reason,
            adapter="cowrie",
        )

