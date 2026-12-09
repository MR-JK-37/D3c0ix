"""Decoy login portal + fake REST API (PS03 item 1, decoy service).

This is a FastAPI *sub-application* that is the decoy itself — not the
real server's read API. It serves a realistic-looking login form and a
small fake REST API, and logs every request as a structured `Event`
published through `DecoyService.emit()`. It never grants real access:
`POST /login` always returns a generic "invalid credentials" response,
regardless of whether the submitted username/password matched one of
the honey accounts in `decoy/portal/honeytokens.py` — the only effect of
a match is that the logged Event is tagged
`labels["honeytoken_used"] = "true"` for later analysis.

All data returned by the fake API endpoints is hardcoded fake data, never
pulled from a real database or any upstream system.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import uuid

import uvicorn
from fastapi import FastAPI, Form, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from decoy.framework.service import DecoyService
from decoy.portal.honeytokens import is_honey_account
from shared.events import Event

SESSION_COOKIE_NAME = "d3c0ix_sid"

LOGIN_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Corporate Portal — Sign In</title>
  <style>
    body {{ font-family: Arial, sans-serif; background: #f4f6f8; display: flex;
           justify-content: center; align-items: center; height: 100vh; margin: 0; }}
    .card {{ background: #fff; padding: 2.5rem; border-radius: 8px;
             box-shadow: 0 2px 8px rgba(0,0,0,0.15); width: 320px; }}
    h1 {{ font-size: 1.25rem; margin-bottom: 1.5rem; color: #1a1a2e; }}
    label {{ display: block; margin-bottom: 0.25rem; font-size: 0.85rem; color: #444; }}
    input {{ width: 100%; padding: 0.5rem; margin-bottom: 1rem; box-sizing: border-box;
             border: 1px solid #ccc; border-radius: 4px; }}
    button {{ width: 100%; padding: 0.6rem; background: #2457c5; color: #fff;
              border: none; border-radius: 4px; cursor: pointer; font-weight: bold; }}
    .msg {{ color: #b00020; font-size: 0.85rem; margin-bottom: 1rem; min-height: 1em; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Internal Employee Portal</h1>
    <div class="msg">{message}</div>
    <form method="post" action="/login">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" autocomplete="username" required>
      <label for="password">Password</label>
      <input type="password" id="password" name="password" autocomplete="current-password" required>
      <button type="submit">Sign In</button>
    </form>
  </div>
</body>
</html>
"""

# Hardcoded fake user/account records — never a real database.
FAKE_USERS = [
    {"id": 1, "username": "jsmith", "full_name": "John Smith", "department": "Finance"},
    {"id": 2, "username": "agarcia", "full_name": "Ana Garcia", "department": "Engineering"},
    {"id": 3, "username": "bwilliams", "full_name": "Brian Williams", "department": "Operations"},
]

FAKE_ACCOUNTS = {
    "acct-1001": {"account_id": "acct-1001", "owner": "jsmith", "balance_usd": 18420.55, "status": "active"},
    "acct-1002": {"account_id": "acct-1002", "owner": "agarcia", "balance_usd": 923.10, "status": "active"},
    "acct-1003": {"account_id": "acct-1003", "owner": "bwilliams", "balance_usd": 4410.00, "status": "frozen"},
}


def _client_source(request: Request) -> str:
    if request.client is not None:
        return request.client.host
    return "unknown"


def _session_id(request: Request, response: Response) -> str:
    """Derive a correlation session id from the client IP plus an opaque
    cookie. This is NOT a real auth session — just a correlation id used
    so the same visitor's requests can be grouped by later analysis."""
    existing = request.cookies.get(SESSION_COOKIE_NAME)
    if existing:
        return f"{_client_source(request)}:{existing}"
    token = secrets.token_hex(16)
    response.set_cookie(SESSION_COOKIE_NAME, token, httponly=True, samesite="lax")
    return f"{_client_source(request)}:{token}"


def create_portal_app(service: "PortalService") -> FastAPI:
    app = FastAPI(title="decoy-portal", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.service = service

    @app.middleware("http")
    async def _enforce_resource_limits(request: Request, call_next):
        if not service.connection_admitted():
            source = _client_source(request)
            event = Event.from_raw_payload(
                session_id=f"{source}:over-limit",
                source=source,
                service="portal",
                action="connection_rejected_limit",
                target=str(request.url.path),
                raw_payload="",
            )
            await service.emit(event)
            return JSONResponse(content={"error": "service at capacity"}, status_code=503)
        try:
            return await asyncio.wait_for(call_next(request), timeout=service.max_session_seconds)
        except asyncio.TimeoutError:
            return JSONResponse(content={"error": "session timed out"}, status_code=504)
        finally:
            service.connection_released()

    async def _emit(request: Request, response: Response, *, action: str, target: str, raw_payload: str) -> None:
        session_id = _session_id(request, response)
        event = Event.from_raw_payload(
            session_id=session_id,
            source=_client_source(request),
            service="portal",
            action=action,
            target=target,
            raw_payload=raw_payload,
        )
        await service.emit(event)

    # NOTE (bug found and fixed in Phase 5, see docs/PROGRESS.md): every
    # handler below sets the session cookie directly on the SAME response
    # object it returns, rather than on a separate FastAPI-injected
    # `Response` parameter. FastAPI does NOT merge headers set on an
    # injected `Response` parameter into a *different* response object a
    # handler constructs and returns — only headers set on the object
    # that is actually returned reach the client. The original Phase 2
    # code called `_session_id(request, response)` against an injected
    # `response` parameter and then returned a brand-new `HTMLResponse`,
    # so `Set-Cookie` was silently never delivered: every request from a
    # given client was treated as cookie-less, and the portal minted a
    # fresh random session token on every single request. This broke any
    # multi-request session correlation (the exact mechanism
    # `analysis/rules/corpus/{brute_force,credential_stuffing,
    # scanning_recon}.yaml` depend on), surfaced when Phase 5's
    # simulators tried to reconstruct a stable session_id from the
    # cookie a real browser/client would actually receive.

    @app.get("/", response_class=HTMLResponse)
    async def root(request: Request) -> HTMLResponse:
        html = LOGIN_PAGE_HTML.format(message="")
        response = HTMLResponse(content=html)
        await _emit(request, response, action="page_view", target="/", raw_payload="")
        return response

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> HTMLResponse:
        html = LOGIN_PAGE_HTML.format(message="")
        response = HTMLResponse(content=html)
        await _emit(request, response, action="page_view", target="/login", raw_payload="")
        return response

    @app.post("/login", response_class=HTMLResponse)
    async def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ) -> HTMLResponse:
        # ALWAYS a generic failure — never grants real access, regardless
        # of whether the credentials matched a honey account.
        response = HTMLResponse(content=LOGIN_PAGE_HTML.format(message="Invalid username or password."), status_code=401)

        session_id = _session_id(request, response)
        honeytoken_hit = is_honey_account(username)
        labels = {"honeytoken_used": "true"} if honeytoken_hit else {}
        event = Event.from_raw_payload(
            session_id=session_id,
            source=_client_source(request),
            service="portal",
            action="login_attempt",
            target="/login",
            raw_payload=f"username={username}&password={password}",
            labels=labels,
            features={"username_len": len(username), "password_len": len(password)},
        )
        await service.emit(event)

        return response

    @app.get("/api/users")
    async def api_users(request: Request) -> JSONResponse:
        response = JSONResponse(content={"users": FAKE_USERS})
        await _emit(request, response, action="api_read", target="/api/users", raw_payload="")
        return response

    @app.get("/api/accounts/{account_id}")
    async def api_account(request: Request, account_id: str) -> JSONResponse:
        record = FAKE_ACCOUNTS.get(account_id)
        if record is None:
            response = JSONResponse(content={"error": "account not found"}, status_code=404)
        else:
            response = JSONResponse(content=record)
        await _emit(
            request,
            response,
            action="api_read",
            target=f"/api/accounts/{account_id}",
            raw_payload=account_id,
        )
        return response

    return app


class PortalService(DecoyService):
    """Decoy login portal + fake REST API, served over HTTP via uvicorn.

    `start()`/`stop()` run/stop a `uvicorn.Server` programmatically inside
    an asyncio task, so the service can be embedded in any asyncio
    process (tests, a multi-service runner, or `python -m decoy.portal.app`).
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8081,
        max_connections: int = 50,
        max_session_seconds: float = 30.0,
        redis_url: str | None = None,
    ) -> None:
        super().__init__(
            "portal",
            max_connections=max_connections,
            max_session_seconds=max_session_seconds,
            redis_url=redis_url,
        )
        self.host = host
        self.port = port
        self._app = create_portal_app(self)
        self._uvicorn_server: uvicorn.Server | None = None
        self._serve_task: asyncio.Task | None = None

    @property
    def app(self) -> FastAPI:
        return self._app

    async def start(self) -> None:
        config = uvicorn.Config(
            self._app,
            host=self.host,
            port=self.port,
            log_level="warning",
            lifespan="off",
        )
        server = uvicorn.Server(config)
        self._uvicorn_server = server
        self._serve_task = asyncio.create_task(server.serve())
        # Wait until uvicorn has actually bound the listening socket.
        while not server.started:
            await asyncio.sleep(0.01)
        self._running = True

    async def stop(self) -> None:
        if self._uvicorn_server is not None:
            self._uvicorn_server.should_exit = True
        if self._serve_task is not None:
            await self._serve_task
        self._running = False

    async def handle(self, *args, **kwargs) -> None:  # pragma: no cover - transport is HTTP via uvicorn
        """Per-request handling is done by the FastAPI route handlers
        above (each of which calls `self.emit(...)`); uvicorn/FastAPI
        owns the actual connection accept loop for this transport, so
        there is no separate `handle()` call site here."""
        raise NotImplementedError("PortalService is driven by uvicorn/FastAPI routes, not handle()")


if __name__ == "__main__":

    async def _main() -> None:
        service = PortalService(
            host=os.environ.get("PORTAL_HOST", "127.0.0.1"),
            port=int(os.environ.get("PORTAL_PORT", "8081")),
        )
        await service.start()
        print(f"decoy portal listening on http://{service.host}:{service.port}")
        try:
            while True:
                await asyncio.sleep(3600)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await service.stop()
            await service.close()

    asyncio.run(_main())
