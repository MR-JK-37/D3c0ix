"""Session feature extraction and Layer 1/Layer 2 suspicious interaction detection (PAVE-03)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Sequence
from shared.schemas import InteractionEvent

SQLI_PATTERNS = re.compile(
    r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|\bselect\s+.*\bfrom\b|\bdrop\s+table\b|'\s*or\s*'|--\s*$|\bsleep\(\d+\))",
    re.IGNORECASE,
)
TRAVERSAL_PATTERNS = re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/passwd|/etc/shadow|win\.ini)", re.IGNORECASE)
CMDI_PATTERNS = re.compile(
    r"(;\s*(ls|cat|id|whoami|uname|wget|curl|nc|bash|sh|python)\b|\|\s*(sh|bash|id|cat|nc)\b|`[^`]+`|\$\([^)]+\)|&&\s*(id|whoami|cat|wget|curl))",
    re.IGNORECASE,
)
RCE_PATTERNS = re.compile(
    r"(\$\{jndi:|eval\(|exec\(|system\(|passthru\(|/bin/sh\s+-c|powershell\s+-enc|chmod\s+\+x)",
    re.IGNORECASE,
)
AUTH_BYPASS_PATTERNS = re.compile(r"(x-forwarded-for:\s*127\.0\.0\.1|admin'\s*--|\"\$ne\"|\"\$gt\")", re.IGNORECASE)
ENUM_PATHS = {"/admin", "/wp-login.php", "/.env", "/.git/config", "/phpmyadmin", "/actuator/env", "/swagger.json", "/api/v1/users", "/config.json", "/backup.sql"}
BENIGN_CRAWLER_PATHS = {"/", "/robots.txt", "/sitemap.xml", "/favicon.ico", "/health", "/api/health"}


@dataclass
class SessionFeatures:
    event_count: int = 0
    duration_seconds: float = 0.0
    request_frequency: float = 0.0
    inter_request_mean_s: float = 0.0
    auth_attempts: int = 0
    auth_failures: int = 0
    username_diversity: int = 0
    endpoint_diversity: int = 0
    method_diversity: int = 0
    command_count: int = 0
    payload_count: int = 0
    error_response_count: int = 0
    repeated_request_ratio: float = 0.0
    sqli_hits: int = 0
    traversal_hits: int = 0
    cmdi_hits: int = 0
    rce_hits: int = 0
    auth_bypass_hits: int = 0
    enum_hits: int = 0
    benign_crawler_only: bool = False
    signals: list[str] = field(default_factory=list)

    def to_vector(self) -> list[float]:
        """Numeric feature vector for statistical & Isolation Forest novelty scoring."""
        return [
            float(self.event_count),
            float(self.duration_seconds),
            float(self.request_frequency),
            float(self.auth_failures),
            float(self.username_diversity),
            float(self.endpoint_diversity),
            float(self.method_diversity),
            float(self.command_count),
            float(self.payload_count),
            float(self.error_response_count),
            float(self.repeated_request_ratio),
            float(self.sqli_hits + self.traversal_hits + self.cmdi_hits + self.rce_hits),
        ]


def extract_session_features(events: Sequence[InteractionEvent]) -> SessionFeatures:
    """Extract deterministic & statistical features from a session's ordered events."""
    if not events:
        return SessionFeatures()

    ordered = sorted(events, key=lambda e: e.timestamp)
    t0 = ordered[0].timestamp
    t1 = ordered[-1].timestamp
    duration = max(0.0, (t1 - t0).total_seconds())
    n = len(ordered)
    freq = n / max(duration, 1.0)

    deltas = [
        max(0.0, (ordered[i].timestamp - ordered[i - 1].timestamp).total_seconds())
        for i in range(1, n)
    ]
    mean_delta = sum(deltas) / len(deltas) if deltas else 0.0

    usernames: set[str] = set()
    endpoints: set[str] = set()
    methods: set[str] = set()
    fingerprints: list[str] = []

    feat = SessionFeatures(
        event_count=n,
        duration_seconds=round(duration, 3),
        request_frequency=round(freq, 3),
        inter_request_mean_s=round(mean_delta, 3),
    )

    for ev in ordered:
        if ev.auth_attempted:
            feat.auth_attempts += 1
            if not ev.auth_success:
                feat.auth_failures += 1
            if ev.username_attempt:
                usernames.add(ev.username_attempt)

        if ev.path:
            endpoints.add(ev.path.split("?", 1)[0])
        if ev.method:
            methods.add(ev.method.upper())
        if ev.command:
            feat.command_count += 1
        if ev.payload_sha256 or ev.uploaded_file or ev.downloaded_payload:
            feat.payload_count += 1
        if ev.response_status and ev.response_status >= 400:
            feat.error_response_count += 1

        fp = f"{ev.method or ev.protocol}:{ev.path or ev.command or ''}"
        fingerprints.append(fp)

        # Combine inspectable text fields safely
        inspect_blob = " ".join(
            part for part in [
                ev.path or "",
                ev.command or "",
                str(ev.body_metadata.get("query", "")),
                str(ev.body_metadata.get("payload_preview", "")),
                str(ev.body_metadata.get("username", "")),
            ] if part
        )

        if SQLI_PATTERNS.search(inspect_blob):
            feat.sqli_hits += 1
        if TRAVERSAL_PATTERNS.search(inspect_blob):
            feat.traversal_hits += 1
        if CMDI_PATTERNS.search(inspect_blob):
            feat.cmdi_hits += 1
        if RCE_PATTERNS.search(inspect_blob):
            feat.rce_hits += 1
        if AUTH_BYPASS_PATTERNS.search(inspect_blob):
            feat.auth_bypass_hits += 1

        clean_path = (ev.path or "").split("?", 1)[0].lower()
        if clean_path in ENUM_PATHS:
            feat.enum_hits += 1

    feat.username_diversity = len(usernames)
    feat.endpoint_diversity = len(endpoints)
    feat.method_diversity = len(methods)
    if n > 1:
        feat.repeated_request_ratio = round(1.0 - (len(set(fingerprints)) / n), 3)

    # Layer 1/2 signals
    if feat.auth_failures >= 5 and feat.username_diversity <= 2:
        feat.signals.append(f"Repeated login failures ({feat.auth_failures} failures)")
    if feat.auth_failures >= 4 and feat.username_diversity >= 4:
        feat.signals.append(f"Password spraying pattern ({feat.username_diversity} usernames)")
    if feat.sqli_hits > 0:
        feat.signals.append(f"SQL injection indicators ({feat.sqli_hits})")
    if feat.traversal_hits > 0:
        feat.signals.append(f"Path traversal indicators ({feat.traversal_hits})")
    if feat.cmdi_hits > 0:
        feat.signals.append(f"Command injection indicators ({feat.cmdi_hits})")
    if feat.rce_hits > 0:
        feat.signals.append(f"Remote code execution indicators ({feat.rce_hits})")
    if feat.auth_bypass_hits > 0:
        feat.signals.append(f"Authentication bypass indicators ({feat.auth_bypass_hits})")
    if feat.enum_hits >= 2 or (feat.endpoint_diversity >= 6 and feat.error_response_count >= 4):
        feat.signals.append(f"Directory/service enumeration ({feat.endpoint_diversity} endpoints)")
    if feat.payload_count > 0:
        feat.signals.append(f"Payload/file transfer activity ({feat.payload_count})")
    if feat.request_frequency > 5.0 and feat.event_count >= 10:
        feat.signals.append(f"High request rate ({feat.request_frequency:.1f} req/s)")

    # PAVE-03: Avoid classifying normal automated crawlers as confirmed attackers
    if (
        not feat.signals
        and endpoints.issubset(BENIGN_CRAWLER_PATHS)
        and feat.auth_attempts == 0
        and feat.command_count == 0
        and feat.payload_count == 0
    ):
        feat.benign_crawler_only = True

    return feat

