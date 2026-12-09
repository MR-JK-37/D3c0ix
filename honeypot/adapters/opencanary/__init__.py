"""OpenCanary Low-Interaction Honeypot Adapter (BSD-3-Clause)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from backend.config import settings
from honeypot.adapters.base import HoneypotAdapter
from shared.cryptography import redact_secret
from shared.schemas import InteractionEvent

LOGTYPE_MAP = {
    2000: ("FTP", 21, "ftp-login"),
    3000: ("HTTP", 80, "http-get"),
    3001: ("HTTP", 80, "http-login"),
    4000: ("SSH", 22, "ssh-connect"),
    5001: ("TCP", 0, "portscan"),
    8001: ("MYSQL", 3306, "mysql-login"),
}


class OpenCanaryAdapter(HoneypotAdapter):
    name = "opencanary"
    version = "0.9.4-adapter"
    license = "BSD-3-Clause"
    security_limitations = [
        "Only explicitly enabled low-interaction services are exposed.",
        "Runs in an isolated network namespace with no production DB access.",
    ]

    def __init__(self, log_path: Path | None = None) -> None:
        super().__init__(log_path or settings.opencanary_log)

    def parse_line(self, raw_line: str) -> InteractionEvent | None:
        if not raw_line:
            return None
        try:
            data = json.loads(raw_line)
        except json.JSONDecodeError:
            return None

        if "logtype" not in data:
            return None

        logtype = int(data.get("logtype", 0))
        proto, default_port, label = LOGTYPE_MAP.get(logtype, ("TCP", int(data.get("dst_port", 0)), f"logtype-{logtype}"))
        src_ip = str(data.get("src_host", data.get("src_ip", "0.0.0.0")))
        dst_port = int(data.get("dst_port", default_port))
        logdata = data.get("logdata") or {}
        username = logdata.get("USERNAME") or logdata.get("username")
        password = logdata.get("PASSWORD") or logdata.get("password")

        return InteractionEvent(
            event_id=f"oc-{uuid.uuid4().hex[:12]}",
            timestamp=datetime.now(timezone.utc),
            session_id=f"opencanary-{src_ip}-{dst_port}",
            source_ip=src_ip,
            source_port=data.get("src_port"),
            dest_service=f"opencanary-{proto.lower()}",
            dest_port=dst_port,
            protocol=proto,
            path=logdata.get("PATH"),
            auth_attempted=bool(username or password),
            auth_success=False,
            username_attempt=str(username)[:128] if username else None,
            secret_hmac=redact_secret(str(password), settings.redaction_salt) if password else None,
            response_summary=f"OpenCanary {label}",
            adapter="opencanary",
        )

