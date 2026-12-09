"""Integration & unit tests for decoy/phishing_browser."""

from __future__ import annotations

import asyncio
import uuid

import pytest
import uvicorn
from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse

from decoy.phishing_browser.honey_creds import HoneyIdentityProvider
from decoy.phishing_browser.service import PhishingBrowserService
from decoy.phishing_browser.ssrf import SsrfBlockedError, validate_destination
from server.ingest.stream import EVENTS_STREAM, EventStream


def test_ssrf_guard_blocks_private_loopback_metadata_and_offline_external():
    for blocked in (
        "http://127.0.0.1:8000/health",
        "http://[::1]:8000/",
        "http://10.0.0.5/admin",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
    ):
        with pytest.raises(SsrfBlockedError):
            validate_destination(blocked, egress_mode="controlled")

    with pytest.raises(SsrfBlockedError):
        validate_destination("https://example.com/login", egress_mode="offline")

    assert validate_destination("http://127.0.0.1:18089/phish", egress_mode="offline", allow_test_hosts=("127.0.0.1",))


def test_honey_identity_provider_mints_unique_creds_and_detects_reuse():
    provider = HoneyIdentityProvider()
    c1 = provider.mint_for_session("sess-1")
    c2 = provider.mint_for_session("sess-2")
    assert c1.username != c2.username
    assert c1.password != c2.password
    assert c1.token != c2.token

    # Same session is not cross-session reuse
    assert provider.check_reuse(username=c1.username, current_session_id="sess-1") is None
    # Different session using c1's honey username triggers reuse match
    reused = provider.check_reuse(username=c1.username, current_session_id="sess-other")
    assert reused is not None
    assert reused.session_id == "sess-1"


@pytest.mark.asyncio
async def test_phishing_browser_detects_login_form_submits_honey_creds_and_streams_frames(
    redis_client,
):
    captured_posts: list[tuple[str, str]] = []
    fixture_app = FastAPI()

    @fixture_app.get("/phish", response_class=HTMLResponse)
    async def phish_page() -> str:
        return """<!doctype html>
        <html>
          <head><title>Fake Bank Sign In</title></head>
          <body>
            <form method="post" action="/steal">
              <input type="email" name="email" />
              <input type="password" name="password" />
              <button type="submit">Login</button>
            </form>
            <script>console.log("phish-kit");</script>
          </body>
        </html>"""

    @fixture_app.post("/steal")
    async def steal(email: str = Form(""), password: str = Form("")) -> dict[str, str]:
        captured_posts.append((email, password))
        return {"status": "captured"}

    config = uvicorn.Config(fixture_app, host="127.0.0.1", port=18089, log_level="error")
    server = uvicorn.Server(config)
    srv_task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.05)

    stream = EventStream(redis_client)
    browser_svc = PhishingBrowserService(
        stream,
        max_session_seconds=20.0,
        egress_mode="offline",
        allow_test_hosts=("127.0.0.1",),
    )
    frames: list[str] = []

    async def _on_frame(_sid: str, b64: str) -> None:
        frames.append(b64)

    sid = str(uuid.uuid4())
    try:
        await browser_svc.start()
        result = await browser_svc.inspect_url(
            "http://127.0.0.1:18089/phish",
            session_id=sid,
            auto_submit_honey_creds=True,
            frame_callback=_on_frame,
        )
    finally:
        await browser_svc.stop()
        server.should_exit = True
        await srv_task

    assert result.login_form_detected is True
    assert result.title == "Fake Bank Sign In"
    assert result.honey_credential is not None
    assert len(captured_posts) == 1
    assert captured_posts[0][0] == result.honey_credential.email
    assert captured_posts[0][1] == result.honey_credential.password
    assert len(frames) >= 1

    entries = await redis_client.xrange(EVENTS_STREAM, "-", "+")
    actions = [
        fields[b"data"].decode("utf-8") if isinstance(fields[b"data"], bytes) else fields["data"]
        for _, fields in entries
    ]
    joined = "\n".join(actions)
    assert "phishing_login_form_detected" in joined
    assert "phishing_exfil_attempt" in joined

