"""Isolated Playwright Chromium phishing browser decoy.

Opens untrusted URLs inside an isolated browser context, detects login
forms, substitutes unique per-link honey credentials, records redirects,
scripts, and form/XHR exfiltration attempts as structured Events, and
streams CDP screencast frames to attached subscribers.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from playwright.async_api import (
    Browser,
    BrowserContext,
    Page,
    Request,
    Response,
    Route,
    async_playwright,
)
from playwright.async_api import (
    Error as PlaywrightError,
)

from decoy.framework.service import DecoyService
from decoy.phishing_browser.honey_creds import HoneyCredential, HoneyIdentityProvider
from decoy.phishing_browser.ssrf import (
    MAX_REDIRECTS,
    EgressMode,
    SsrfBlockedError,
    get_egress_mode,
    validate_destination,
)
from server.ingest.stream import EventStream
from shared.events import Event

logger = logging.getLogger(__name__)


def _default_chromium_executable() -> str | None:
    env_path = os.environ.get("CHROMIUM_EXECUTABLE")
    if env_path and os.path.exists(env_path):
        return env_path
    for candidate in ("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"):
        if os.path.exists(candidate):
            return candidate
    return shutil.which("chromium")


@dataclass
class PhishingInspectionResult:
    session_id: str
    url: str
    final_url: str
    title: str
    login_form_detected: bool
    redirect_chain: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    exfil_targets: list[str] = field(default_factory=list)
    honey_credential: HoneyCredential | None = None
    last_frame_b64: str | None = None


class PhishingBrowserService(DecoyService):
    """DecoyService managing isolated Playwright Chromium sessions."""

    def __init__(
        self,
        stream: EventStream,
        *,
        identity_provider: HoneyIdentityProvider | None = None,
        max_connections: int = 8,
        max_session_seconds: float = 30.0,
        executable_path: str | None = None,
        egress_mode: EgressMode | None = None,
        allow_test_hosts: tuple[str, ...] = (),
        ignore_https_errors: bool = False,
    ) -> None:
        super().__init__(
            "phishing_browser",
            max_connections=max_connections,
            max_session_seconds=max_session_seconds,
            stream=stream,
        )
        self.identity_provider = identity_provider or HoneyIdentityProvider()
        self._executable_path = executable_path or _default_chromium_executable()
        self.egress_mode: EgressMode = egress_mode or get_egress_mode()
        self.allow_test_hosts = allow_test_hosts
        self.ignore_https_errors = ignore_https_errors
        self._playwright: Any = None
        self._browser: Browser | None = None
        self._active_pages: dict[str, Page] = {}

    async def start(self) -> None:
        if self._running:
            return
        self._playwright = await async_playwright().start()
        args = [
            "--disable-dev-shm-usage",
            "--disable-background-networking",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-sync",
        ]
        if os.environ.get("D3C0IX_BROWSER_NO_SANDBOX") == "1":
            args.append("--no-sandbox")
        launch_kwargs: dict[str, Any] = {
            "headless": True,
            "args": args,
        }
        if self._executable_path:
            launch_kwargs["executable_path"] = self._executable_path
        self._browser = await self._playwright.chromium.launch(**launch_kwargs)
        self._running = True

    async def stop(self) -> None:
        self._running = False
        for page in list(self._active_pages.values()):
            try:
                await page.close()
            except PlaywrightError as exc:
                logger.debug("ignoring page close error: %s", exc)
        self._active_pages.clear()
        if self._browser is not None:
            await self._browser.close()
            self._browser = None
        if self._playwright is not None:
            await self._playwright.stop()
            self._playwright = None

    async def inspect_url(
        self,
        url: str,
        *,
        session_id: str,
        source: str = "android-guard",
        auto_submit_honey_creds: bool = True,
        frame_callback: Callable[[str, str], Awaitable[None]] | None = None,
    ) -> PhishingInspectionResult:
        """Open `url` in a fresh isolated context, detect forms/exfil, and emit Events."""
        # Pre-flight SSRF / egress policy check before opening browser context
        try:
            validate_destination(
                url,
                egress_mode=self.egress_mode,
                allow_test_hosts=self.allow_test_hosts,
            )
        except SsrfBlockedError as exc:
            await self.emit(
                Event.from_raw_payload(
                    session_id=session_id,
                    source=source,
                    service="phishing_browser",
                    action="phishing_ssrf_blocked",
                    target=url,
                    raw_payload=str(exc),
                )
            )
            raise

        if not self._running or self._browser is None:
            await self.start()
        if not self.connection_admitted():
            await self.emit(
                Event.from_raw_payload(
                    session_id=session_id,
                    source=source,
                    service="phishing_browser",
                    action="connection_rejected_limit",
                    target=url,
                    raw_payload=url,
                )
            )
            raise RuntimeError("phishing_browser at capacity")

        result_holder: list[PhishingInspectionResult] = []

        async def _run() -> None:
            assert self._browser is not None
            context: BrowserContext = await self._browser.new_context(
                viewport={"width": 412, "height": 840},
                java_script_enabled=True,
                ignore_https_errors=self.ignore_https_errors,
            )

            async def _route_guard(route: Route) -> None:
                req_url = route.request.url
                if req_url.startswith(("data:", "about:")):
                    await route.continue_()
                    return
                try:
                    validate_destination(
                        req_url,
                        egress_mode=self.egress_mode,
                        allow_test_hosts=self.allow_test_hosts,
                    )
                    if len(redirect_chain) >= MAX_REDIRECTS and route.request.is_navigation_request():
                        raise SsrfBlockedError(f"Exceeded max redirects ({MAX_REDIRECTS})")
                except SsrfBlockedError as exc:
                    await self.emit(
                        Event.from_raw_payload(
                            session_id=session_id,
                            source=source,
                            service="phishing_browser",
                            action="phishing_ssrf_blocked",
                            target=req_url,
                            raw_payload=str(exc),
                        )
                    )
                    await route.abort("blockedbyclient")
                    return
                await route.continue_()

            await context.route("**/*", _route_guard)
            page = await context.new_page()
            self._active_pages[session_id] = page
            cred = self.identity_provider.mint_for_session(session_id)
            redirect_chain: list[str] = []
            exfil_targets: list[str] = []
            last_frame: list[str | None] = [None]
            cdp_session = None

            async def _on_request(req: Request) -> None:
                if req.is_navigation_request() and req.redirected_from is not None:
                    redirect_chain.append(req.url)
                    await self.emit(
                        Event.from_raw_payload(
                            session_id=session_id,
                            source=source,
                            service="phishing_browser",
                            action="phishing_redirect",
                            target=req.url,
                            raw_payload=f"{req.redirected_from.url} -> {req.url}",
                        )
                    )
                if req.method in {"POST", "PUT"}:
                    post_data = req.post_data or ""
                    if cred.username in post_data or cred.password in post_data or cred.email in post_data:
                        exfil_targets.append(req.url)
                        await self.emit(
                            Event.from_raw_payload(
                                session_id=session_id,
                                source=source,
                                service="phishing_browser",
                                action="phishing_exfil_attempt",
                                target=req.url,
                                raw_payload=post_data,
                                labels={"honeytoken_used": "true"},
                            )
                        )

            async def _on_response(resp: Response) -> None:
                if resp.status >= 300 and resp.status < 400:
                    loc = resp.headers.get("location", "")
                    if loc:
                        redirect_chain.append(loc)

            page.on("request", lambda r: asyncio.create_task(_on_request(r)))
            page.on("response", lambda r: asyncio.create_task(_on_response(r)))

            if frame_callback is not None:
                cdp_session = await context.new_cdp_session(page)

                async def _on_frame(params: dict[str, Any]) -> None:
                    data = params.get("data")
                    sid_ack = params.get("sessionId")
                    if isinstance(data, str):
                        last_frame[0] = data
                        await frame_callback(session_id, data)
                    if sid_ack is not None and cdp_session is not None:
                        try:
                            await cdp_session.send("Page.screencastFrameAck", {"sessionId": sid_ack})
                        except PlaywrightError as exc:
                            logger.debug("screencast ack skipped: %s", exc)

                cdp_session.on("Page.screencastFrame", lambda p: asyncio.create_task(_on_frame(p)))
                await cdp_session.send(
                    "Page.startScreencast",
                    {"format": "jpeg", "quality": 60, "maxWidth": 412, "maxHeight": 840},
                )

            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=15000)
                title = await page.title()
                final_url = page.url

                scripts = await page.evaluate(
                    "() => Array.from(document.querySelectorAll('script')).map(s => s.src || '[inline]').slice(0, 20)"
                )
                if scripts:
                    await self.emit(
                        Event.from_raw_payload(
                            session_id=session_id,
                            source=source,
                            service="phishing_browser",
                            action="phishing_script_detected",
                            target=final_url,
                            raw_payload=",".join(scripts),
                        )
                    )

                pw_count = await page.locator("input[type='password']").count()
                login_form_detected = pw_count > 0
                if login_form_detected:
                    await self.emit(
                        Event.from_raw_payload(
                            session_id=session_id,
                            source=source,
                            service="phishing_browser",
                            action="phishing_login_form_detected",
                            target=final_url,
                            raw_payload=f"title={title} password_inputs={pw_count}",
                        )
                    )
                    if auto_submit_honey_creds:
                        user_input = page.locator(
                            "input[type='email'], input[name*='user' i], input[name*='email' i], input[type='text']"
                        ).first
                        if await user_input.count() > 0:
                            await user_input.fill(cred.email)
                        pw_input = page.locator("input[type='password']").first
                        await pw_input.fill(cred.password)
                        submit_btn = page.locator(
                            "button[type='submit'], input[type='submit'], button"
                        ).first
                        if await submit_btn.count() > 0:
                            try:
                                await submit_btn.click(timeout=3000)
                                await page.wait_for_timeout(400)
                            except PlaywrightError as exc:
                                logger.debug("submit click did not complete: %s", exc)

                await self.emit(
                    Event.from_raw_payload(
                        session_id=session_id,
                        source=source,
                        service="phishing_browser",
                        action="phishing_page_loaded",
                        target=final_url,
                        raw_payload=f"title={title}",
                    )
                )

                # Capture a final screenshot frame if CDP screencast didn't emit yet
                if last_frame[0] is None and frame_callback is not None:
                    shot = await page.screenshot(type="jpeg", quality=60)
                    import base64

                    encoded = base64.b64encode(shot).decode("ascii")
                    last_frame[0] = encoded
                    await frame_callback(session_id, encoded)

                result_holder.append(
                    PhishingInspectionResult(
                        session_id=session_id,
                        url=url,
                        final_url=final_url,
                        title=title,
                        login_form_detected=login_form_detected,
                        redirect_chain=redirect_chain,
                        scripts=list(scripts),
                        exfil_targets=exfil_targets,
                        honey_credential=cred,
                        last_frame_b64=last_frame[0],
                    )
                )
            finally:
                self._active_pages.pop(session_id, None)
                if cdp_session is not None:
                    try:
                        await cdp_session.send("Page.stopScreencast")
                    except PlaywrightError as exc:
                        logger.debug("stopScreencast skipped: %s", exc)
                await context.close()

        try:
            await self.run_with_session_limit(_run())
            if not result_holder:
                raise TimeoutError(f"phishing_browser timed out inspecting {url}")
            return result_holder[0]
        finally:
            self.connection_released()
