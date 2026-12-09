"""Standalone isolated URL browser worker service.

Runs Playwright Chromium in a dedicated process/container separate from
the control-plane API so untrusted web content never shares memory or
credentials with the API server.
"""

from __future__ import annotations

import os

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from decoy.phishing_browser.service import PhishingBrowserService
from decoy.phishing_browser.ssrf import SsrfBlockedError
from server.ingest.stream import EventStream


class LinkSubmitRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    source: str = Field(default="android-guard", max_length=128)
    auto_submit_honey_creds: bool = False


class LinkSubmitResponse(BaseModel):
    session_id: str
    url: str
    final_url: str
    title: str
    login_form_detected: bool
    redirect_chain: list[str]
    scripts: list[str]
    exfil_targets: list[str]
    honey_username: str | None = None
    last_frame_b64: str | None = None


def create_browser_worker_app(
    service: PhishingBrowserService | None = None,
) -> FastAPI:
    app = FastAPI(title="D3c0ix Isolated Browser Worker", version="0.1.0")
    svc = service or PhishingBrowserService(EventStream())

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "egress_mode": svc.egress_mode}

    @app.post("/inspect", response_model=LinkSubmitResponse)
    async def inspect(req: LinkSubmitRequest) -> LinkSubmitResponse:
        import uuid
        import redis.asyncio as aioredis

        sid = str(uuid.uuid4())
        redis_url = os.environ.get("REDIS_URL", "redis://redis:6379/0")
        pub_client = aioredis.from_url(redis_url)

        async def _publish_frame(session_id: str, frame_b64: str) -> None:
            try:
                await pub_client.publish(f"phishing:frames:{session_id}", frame_b64)
            except Exception:
                pass

        try:
            res = await svc.inspect_url(
                req.url,
                session_id=sid,
                source=req.source,
                frame_callback=_publish_frame,
                auto_submit_honey_creds=req.auto_submit_honey_creds,
            )
        except SsrfBlockedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        finally:
            await pub_client.aclose()
        return LinkSubmitResponse(
            session_id=res.session_id,
            url=res.url,
            final_url=res.final_url,
            title=res.title,
            login_form_detected=res.login_form_detected,
            redirect_chain=res.redirect_chain,
            scripts=res.scripts,
            exfil_targets=res.exfil_targets,
            honey_username=res.honey_credential.username if res.honey_credential else None,
            last_frame_b64=res.last_frame_b64,
        )

    return app


def main() -> None:
    host = os.environ.get("BROWSER_WORKER_HOST", "0.0.0.0")
    port = int(os.environ.get("BROWSER_WORKER_PORT", "8090"))
    uvicorn.run(create_browser_worker_app(), host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()

