"""Dionaea Optional Payload-Collection Honeypot Adapter (GPL-2.0)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from backend.config import settings
from honeypot.adapters.base import HoneypotAdapter
from shared.schemas import InteractionEvent


class DionaeaAdapter(HoneypotAdapter):
    name = "dionaea"
    version = "0.11.0-adapter"
    license = "GPL-2.0"
    security_limitations = [
        "Optional payload collector only (SMB/HTTP/FTP/TFTP/MSSQL/MySQL/MQTT).",
        "Captured payloads are NEVER executed inside the Dionaea worker.",
    ]

    def __init__(self, log_path: Path | None = None) -> None:
        super().__init__(log_path or settings.dionaea_log)

    def parse_line(self, raw_line: str) -> InteractionEvent | None:
        if not raw_line:
            return None
        try:
            data = json.loads(raw_line)
        except json.JSONDecodeError:
            return None

        if "connection" not in data:
            return None
        conn = data["connection"]
        src_ip = str(conn.get("remote_host", "0.0.0.0"))
        dst_port = int(conn.get("local_port", 445))
        proto = str(conn.get("protocol", "SMB")).upper()
        sha256 = data.get("sha256") or data.get("download", {}).get("sha256")
        url = data.get("url") or data.get("download", {}).get("url")

        return InteractionEvent(
            event_id=f"dio-{uuid.uuid4().hex[:12]}",
            timestamp=datetime.now(timezone.utc),
            session_id=f"dionaea-{src_ip}-{dst_port}",
            source_ip=src_ip,
            source_port=conn.get("remote_port"),
            dest_service=f"dionaea-{proto.lower()}",
            dest_port=dst_port,
            protocol=proto,
            downloaded_payload=str(url)[:512] if url else None,
            payload_sha256=str(sha256) if sha256 else None,
            response_summary=f"Dionaea {proto} interaction",
            adapter="dionaea",
        )

