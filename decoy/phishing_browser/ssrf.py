"""SSRF, private-IP, metadata-service, and DNS-rebinding guards for phishing_browser."""

from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Iterable
from typing import Literal
from urllib.parse import urlparse

EgressMode = Literal["offline", "controlled"]

BLOCKED_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
        "fd00:ec2::254",
    }
)

MAX_REDIRECTS = 5


class SsrfBlockedError(ValueError):
    """Raised when a URL or resolved IP violates the browser egress policy."""


def get_egress_mode() -> EgressMode:
    raw = os.environ.get("D3C0IX_EGRESS_MODE", "offline").strip().lower()
    if raw == "controlled":
        return "controlled"
    return "offline"


def _is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_destination(
    url: str,
    *,
    egress_mode: EgressMode | None = None,
    allow_test_hosts: Iterable[str] = (),
) -> str:
    """Validate scheme, hostname, and every DNS-resolved IP against the egress policy."""
    mode = egress_mode or get_egress_mode()
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise SsrfBlockedError(f"Blocked unsupported scheme or missing host: {url}")

    host = parsed.hostname.lower().strip("[]")
    allowed_test = {h.lower() for h in allow_test_hosts}

    if host in BLOCKED_HOSTNAMES:
        raise SsrfBlockedError(f"Blocked metadata/internal hostname: {host}")

    if mode == "offline":
        if host not in allowed_test:
            raise SsrfBlockedError(
                f"Offline mode blocks external destination '{host}'; switch to controlled mode for live URLs"
            )
        return url

    # Controlled mode: allow public IPs only (unless explicitly whitelisted for local test fixtures)
    if host in allowed_test:
        return url

    try:
        # Direct IP literal check
        if _is_forbidden_ip(host):
            raise SsrfBlockedError(f"Blocked private/loopback/link-local IP: {host}")
        return url
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise SsrfBlockedError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise SsrfBlockedError(f"No DNS records for {host}")

    for info in infos:
        resolved_ip = str(info[4][0]).split("%")[0]
        if _is_forbidden_ip(resolved_ip):
            raise SsrfBlockedError(f"Blocked DNS resolution to non-public IP {resolved_ip} for {host}")

    return url

