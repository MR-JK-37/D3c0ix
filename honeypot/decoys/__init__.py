"""Realistic Decoy Web Login Portal, Decoy REST API, and Decoy DB personality (PAVE-01)."""
from __future__ import annotations

import uuid
from fastapi import FastAPI, Form, Request, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from backend.config import settings
from backend.database import AsyncSessionLocal
from backend.models import PayloadRecord
from honeypot.core import get_personality
from honeypot.event_collector import ingest_interaction
from shared.cryptography import encrypt_bytes, redact_headers, redact_secret, sha256_bytes
from shared.schemas import InteractionEvent


def _session_id_for_request(request: Request, service_name: str) -> str:
    cookie_sid = request.cookies.get("pave_decoy_sid")
    if cookie_sid:
        return cookie_sid
    header_sid = request.headers.get("x-decoy-session")
    if header_sid:
        return header_sid
    client_ip = request.client.host if request.client else "unknown"
    return f"decoy-{service_name}-{client_ip}-{uuid.uuid4().hex[:8]}"


async def _record_http_event(
    request: Request,
    service_name: str,
    port: int,
    status_code: int,
    summary: str,
    auth_attempted: bool = False,
    username: str | None = None,
    password: str | None = None,
    body_meta: dict | None = None,
    payload_sha256: str | None = None,
) -> str:
    sid = _session_id_for_request(request, service_name)
    client_ip = request.client.host if request.client else "unknown"
    client_port = request.client.port if request.client else None
    ev = InteractionEvent(
        event_id=f"ev-{uuid.uuid4().hex[:12]}",
        session_id=sid,
        source_ip=client_ip,
        source_port=client_port,
        dest_service=service_name,
        dest_port=port,
        protocol="HTTP",
        method=request.method,
        path=str(request.url.path) + (f"?{request.url.query}" if request.url.query else ""),
        headers=redact_headers(dict(request.headers), settings.redaction_salt),
        body_metadata=body_meta or {},
        auth_attempted=auth_attempted,
        auth_success=False,
        username_attempt=username,
        secret_hmac=redact_secret(password, settings.redaction_salt) if password else None,
        payload_sha256=payload_sha256,
        response_status=status_code,
        response_summary=summary,
        adapter="pave-native",
    )
    async with AsyncSessionLocal() as db:
        await ingest_interaction(db, ev)
        await db.commit()
    return sid


def create_decoy_web_app(personality_id: str = "ubuntu-enterprise-web", port: int = 8081) -> FastAPI:
    """Create isolated Decoy Login Portal & Web Application."""
    p = get_personality(personality_id)
    app = FastAPI(title=p.app_name, version=p.app_version, docs_url=None, redoc_url=None)

    @app.get("/", response_class=HTMLResponse)
    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request):
        sid = await _record_http_event(request, "decoy-web-portal", port, 200, "Served decoy login portal")
        html = f"""<!doctype html>
<html><head><title>{p.app_name} — Sign In</title>
<style>body{{font-family:sans-serif;background:#0f172a;color:#e2e8f0;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}}
.card{{background:#1e293b;padding:2rem;border-radius:8px;width:340px;box-shadow:0 4px 20px rgba(0,0,0,.4)}}
input{{width:100%;padding:.6rem;margin:.5rem 0 1rem;border-radius:4px;border:1px solid #334155;background:#0f172a;color:#fff;box-sizing:border-box}}
button{{width:100%;padding:.7rem;background:#2563eb;color:#fff;border:0;border-radius:4px;cursor:pointer;font-weight:600}}</style></head>
<body><div class="card"><h2>{p.app_name}</h2><p style="color:#94a3b8;font-size:.85rem">Host: {p.hostname} | v{p.app_version}</p>
<form method="post" action="/login">
<label>Username</label><input name="username" required />
<label>Password</label><input name="password" type="password" required />
<button type="submit">Sign In</button></form></div></body></html>"""
        resp = HTMLResponse(html, headers={"Server": p.server_header})
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    @app.post("/login")
    async def do_login(request: Request, username: str = Form(default=""), password: str = Form(default="")):
        sid = await _record_http_event(
            request,
            "decoy-web-portal",
            port,
            401,
            "Decoy login attempt rejected",
            auth_attempted=True,
            username=username[:128],
            password=password,
            body_meta={"username": username[:128]},
        )
        resp = JSONResponse(
            {"error": "Invalid credentials", "host": p.hostname},
            status_code=401,
            headers={"Server": p.server_header},
        )
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots(request: Request):
        await _record_http_event(request, "decoy-web-portal", port, 200, "Served robots.txt")
        return PlainTextResponse("User-agent: *\nDisallow: /admin\nDisallow: /backup\n")

    @app.post("/upload")
    async def decoy_upload(request: Request, file: UploadFile = File(...)):
        data = await file.read(10 * 1024 * 1024)
        digest = sha256_bytes(data)
        enc_path = settings.evidence_dir / f"{digest}.enc"
        if not enc_path.exists():
            enc_path.write_bytes(encrypt_bytes(data, settings.evidence_encryption_key))
        async with AsyncSessionLocal() as db:
            existing = await db.get(PayloadRecord, digest)
            if not existing:
                db.add(PayloadRecord(
                    sha256=digest,
                    filename=file.filename or "upload.bin",
                    size_bytes=len(data),
                    mime_type=file.content_type or "application/octet-stream",
                    source_session_id=_session_id_for_request(request, "decoy-web-portal"),
                    encrypted_blob_path=str(enc_path),
                ))
                await db.commit()
        sid = await _record_http_event(
            request,
            "decoy-web-portal",
            port,
            202,
            f"Captured uploaded payload {digest[:12]}",
            body_meta={"filename": file.filename, "size": len(data)},
            payload_sha256=digest,
        )
        resp = JSONResponse({"status": "accepted", "reference": digest[:16]}, status_code=202)
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    async def catch_all(request: Request, full_path: str):
        body_bytes = await request.body()
        preview = body_bytes[:512].decode("utf-8", errors="replace") if body_bytes else ""
        status_code = 404
        body_resp = {"error": "Not found", "path": f"/{full_path}", "server": p.server_header}
        if full_path == ".env":
            status_code = 200
            body_resp = {"env": p.fake_paths.get("/var/www/portal/.env", "")}
        sid = await _record_http_event(
            request,
            "decoy-web-portal",
            port,
            status_code,
            f"Catch-all {request.method} /{full_path}",
            body_meta={"query": str(request.url.query), "payload_preview": preview},
        )
        resp = JSONResponse(body_resp, status_code=status_code, headers={"Server": p.server_header})
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    return app


def create_decoy_api_app(personality_id: str = "centos-legacy-api", port: int = 8082) -> FastAPI:
    """Create isolated Decoy REST API & Database Personality service."""
    p = get_personality(personality_id)
    app = FastAPI(title=f"{p.app_name} (Decoy)", version=p.app_version, docs_url=None, redoc_url=None)

    @app.get("/api/health")
    async def health(request: Request):
        await _record_http_event(request, "decoy-rest-api", port, 200, "API health check")
        return {"status": "ok", "service": p.app_name, "version": p.app_version, "host": p.hostname}

    @app.post("/api/v1/auth/token")
    async def auth_token(request: Request):
        try:
            payload = await request.json()
        except Exception:
            payload = {}
        username = str(payload.get("username", ""))[:128]
        password = str(payload.get("password", ""))
        sid = await _record_http_event(
            request,
            "decoy-rest-api",
            port,
            401,
            "Decoy API token request rejected",
            auth_attempted=True,
            username=username,
            password=password,
            body_meta={"username": username, "payload_preview": str(payload)[:256]},
        )
        resp = JSONResponse({"error": "invalid_grant", "message": "Authentication failed"}, status_code=401)
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    @app.get("/api/v1/users")
    async def list_users(request: Request, page: int = 1, q: str = ""):
        sid = await _record_http_event(
            request,
            "decoy-rest-api",
            port,
            200,
            "Decoy users directory queried",
            body_meta={"query": q, "page": page},
        )
        fake_items = [{"id": idx + 1, "username": u, "role": "staff"} for idx, u in enumerate(p.fake_users)]
        resp = JSONResponse({"page": page, "total": len(fake_items), "items": fake_items})
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    @app.get("/api/v1/db/schemas")
    async def decoy_db_schemas(request: Request):
        sid = await _record_http_event(request, "decoy-rest-api", port, 200, "Decoy DB schemas queried")
        resp = JSONResponse({"databases": p.fake_db_names, "tables": p.fake_tables})
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
    async def api_catch_all(request: Request, full_path: str):
        body_bytes = await request.body()
        preview = body_bytes[:512].decode("utf-8", errors="replace") if body_bytes else ""
        sid = await _record_http_event(
            request,
            "decoy-rest-api",
            port,
            404,
            f"Decoy API {request.method} /{full_path}",
            body_meta={"query": str(request.url.query), "payload_preview": preview},
        )
        resp = JSONResponse({"error": "endpoint_not_found", "path": f"/{full_path}"}, status_code=404)
        resp.set_cookie("pave_decoy_sid", sid, httponly=True)
        return resp

    return app

