"""Integration tests for P1 API routes: hash lookup, consent APK upload, link submit."""

from __future__ import annotations

import asyncio
import hashlib

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from decoy.phishing_browser.service import PhishingBrowserService
from server.api.app import create_api_app
from server.ingest.stream import EVENTS_STREAM, EventStream


@pytest.mark.asyncio
async def test_p1_hash_lookup_and_consent_apk_upload(db_session_factory, redis_client, tmp_path):
    from sqlalchemy import text

    from server.worker import process_pending_jobs

    async with db_session_factory() as db:
        await db.execute(
            text("TRUNCATE TABLE samples, analysis_jobs, classifications, risk_scores RESTART IDENTITY CASCADE")
        )
        await db.commit()

    stream = EventStream(redis_client)
    app = create_api_app(
        session_factory=db_session_factory,
        stream_factory=lambda: stream,
        quarantine_dir=tmp_path,
    )
    transport = httpx.ASGITransport(app=app)
    apk_bytes = b"PK\x03\x04dummy-apk-payload"
    expected_sha = hashlib.sha256(apk_bytes).hexdigest()

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Hash-first lookup before upload
        h_resp = await client.get(f"/hashes/{expected_sha}")
        assert h_resp.status_code == 200
        assert h_resp.json()["known"] is False

        # Consent=false must be rejected with 403
        no_consent = await client.post(
            "/apks/upload",
            data={"consent_granted": "false", "source": "android-test"},
            files={"file": ("sample.apk", apk_bytes, "application/vnd.android.package-archive")},
        )
        assert no_consent.status_code == 403

        # Non-ZIP bytes must be rejected with 400
        bad_zip = await client.post(
            "/apks/upload",
            data={"consent_granted": "true", "source": "android-test"},
            files={"file": ("not_an_apk.apk", b"NOTAZIP", "application/vnd.android.package-archive")},
        )
        assert bad_zip.status_code == 400

        # Consent=true succeeds, creates durable SampleRow + AnalysisJobRow(status="queued")
        with_consent = await client.post(
            "/apks/upload",
            data={"consent_granted": "true", "source": "android-test"},
            files={"file": ("sample.apk", apk_bytes, "application/vnd.android.package-archive")},
        )
        assert with_consent.status_code == 200
        body = with_consent.json()
        assert body["sha256"] == expected_sha
        assert body["status"] == "queued"
        assert body["duplicate"] is False
        assert (tmp_path / f"{expected_sha}.apk").read_bytes() == apk_bytes

        # Duplicate upload is idempotent
        dup = await client.post(
            "/apks/upload",
            data={"consent_granted": "true", "source": "android-test"},
            files={"file": ("sample.apk", apk_bytes, "application/vnd.android.package-archive")},
        )
        assert dup.status_code == 200
        assert dup.json()["duplicate"] is True
        assert dup.json()["job_id"] == body["job_id"]

        # Worker processes queued job -> completed
        processed = await process_pending_jobs(db_session_factory, quarantine_dir=tmp_path)
        assert processed == 1

        # Hash lookup now returns known=True with completed job
        h_after = await client.get(f"/hashes/{expected_sha}")
        assert h_after.status_code == 200
        assert h_after.json()["known"] is True
        assert h_after.json()["latest_status"] == "completed"

        job_resp = await client.get(f"/jobs/{body['job_id']}")
        assert job_resp.status_code == 200
        assert job_resp.json()["status"] == "completed"
        assert job_resp.json()["static_result"]["sha256"] == expected_sha

    entries = await redis_client.xrange(EVENTS_STREAM, "-", "+")
    assert len(entries) >= 1


@pytest.mark.asyncio
async def test_p1_link_submit_rejects_bad_scheme_and_inspects_http(
    db_session_factory, redis_client, tmp_path
):
    fixture_app = FastAPI()

    @fixture_app.get("/login", response_class=HTMLResponse)
    async def login_form() -> str:
        return """<html><head><title>Portal</title></head><body>
        <form method="post"><input type="text" name="user"/><input type="password" name="pw"/>
        <button type="submit">Go</button></form></body></html>"""

    config = uvicorn.Config(fixture_app, host="127.0.0.1", port=18090, log_level="error")
    server = uvicorn.Server(config)
    srv_task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.05)

    stream = EventStream(redis_client)
    phish_svc = PhishingBrowserService(stream, egress_mode="offline", allow_test_hosts=("127.0.0.1",))
    app = create_api_app(
        session_factory=db_session_factory,
        stream_factory=lambda: stream,
        quarantine_dir=tmp_path,
    )
    # Verify SSRF blocking via default route (127.0.0.1 blocked when not whitelisted)
    transport_default = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport_default, base_url="http://test") as client:
            bad = await client.post("/links/submit", json={"url": "javascript:alert(1)"})
            assert bad.status_code == 400

            ssrf = await client.post(
                "/links/submit",
                json={"url": "http://169.254.169.254/latest/meta-data/"},
            )
            assert ssrf.status_code == 403

            res = await phish_svc.inspect_url(
                "http://127.0.0.1:18090/login",
                session_id="test-p1-link",
                source="android-test",
            )
            assert res.login_form_detected is True
            assert res.honey_credential is not None
    finally:
        await phish_svc.stop()
        server.should_exit = True
        await srv_task

