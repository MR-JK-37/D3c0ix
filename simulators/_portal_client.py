"""Shared helper for simulators that talk to the decoy portal over HTTP.

Not a simulator itself — just the small bit of shared plumbing every
portal-driving simulator needs: build an `httpx.AsyncClient` against the
decoy portal, and reconstruct the exact `session_id` the portal itself
will have assigned (see `decoy/portal/app.py::_session_id`), so ground
truth can be recorded against the real session_id the pipeline will see
in `sessions.session_id` / `events.session_id`.
"""

from __future__ import annotations

import httpx

PORTAL_SESSION_COOKIE_NAME = "d3c0ix_sid"


def new_portal_client(host: str, port: int, *, timeout: float = 5.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=f"http://{host}:{port}", timeout=timeout)


def reconstruct_portal_session_id(client: httpx.AsyncClient, *, client_source: str = "127.0.0.1") -> str:
    """Reconstruct the session_id the decoy portal derived for `client`.

    Mirrors `decoy/portal/app.py::_session_id`: `f"{client_ip}:{cookie_token}"`.
    Must be called only after at least one request has been made through
    `client` (so the portal has had a chance to set the session cookie).
    """
    token = client.cookies.get(PORTAL_SESSION_COOKIE_NAME)
    if token is None:
        raise RuntimeError(
            "portal session cookie not yet set — make at least one request "
            "through this client before reconstructing its session_id"
        )
    return f"{client_source}:{token}"
