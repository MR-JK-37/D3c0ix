"""Real-HTTP tests for decoy.portal.app.PortalService.

Uses httpx.AsyncClient against a really-running uvicorn-backed
PortalService instance (no ASGITransport mocking of the network stack).
Verifies honeytoken tagging, that the HTTP response never reveals a
honeytoken match, and that reads are logged as Events on the real Redis
stream.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest
import pytest_asyncio

from decoy.portal.app import PortalService
from decoy.portal.honeytokens import HONEY_ACCOUNTS
from server.ingest.stream import EVENTS_STREAM
from shared.events import Event

PORTAL_TEST_HOST = "127.0.0.1"
PORTAL_TEST_PORT = 8073
BASE_URL = f"http://{PORTAL_TEST_HOST}:{PORTAL_TEST_PORT}"


async def _drain_events(redis_client, predicate, timeout: float = 5.0) -> Event:
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        entries = await redis_client.xrange(EVENTS_STREAM)
        for _entry_id, fields in entries:
            raw = fields.get(b"data") or fields.get("data")
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            event = Event.model_validate_json(raw)
            if predicate(event):
                return event
        await asyncio.sleep(0.05)
    raise AssertionError("timed out waiting for matching Event on the stream")


@pytest_asyncio.fixture
async def portal_service(redis_client):
    service = PortalService(host=PORTAL_TEST_HOST, port=PORTAL_TEST_PORT, redis_url=None)
    service._stream._client = redis_client
    await service.start()
    yield service
    await service.stop()
    await service.close()


@pytest.mark.asyncio
async def test_honey_account_login_is_tagged_but_response_is_generic(portal_service, redis_client):
    username, password = next(iter(HONEY_ACCOUNTS.items()))

    async with httpx.AsyncClient(base_url=BASE_URL) as client:
        response = await client.post("/login", data={"username": username, "password": password})

    assert response.status_code == 401
    assert "Invalid username or password" in response.text
    # Must NEVER reveal that this was a honeytoken hit or grant access.
    assert "honey" not in response.text.lower()

    event = await _drain_events(
        redis_client,
        lambda e: e.service == "portal" and e.action == "login_attempt" and e.target == "/login",
    )
    assert event.labels.get("honeytoken_used") == "true"


@pytest.mark.asyncio
async def test_non_honey_login_is_not_tagged_and_also_generic(portal_service, redis_client):
    async with httpx.AsyncClient(base_url=BASE_URL) as client:
        response = await client.post(
            "/login", data={"username": "totally_random_user_xyz", "password": "whatever123"}
        )

    assert response.status_code == 401
    assert "Invalid username or password" in response.text

    event = await _drain_events(
        redis_client,
        lambda e: e.service == "portal"
        and e.action == "login_attempt"
        and "totally_random_user_xyz" in e.payload_preview,
    )
    assert event.labels.get("honeytoken_used") != "true"
    assert "honeytoken_used" not in event.labels


@pytest.mark.asyncio
async def test_api_users_read_is_logged_as_event(portal_service, redis_client):
    async with httpx.AsyncClient(base_url=BASE_URL) as client:
        response = await client.get("/api/users")

    assert response.status_code == 200
    body = response.json()
    assert "users" in body
    assert len(body["users"]) > 0

    event = await _drain_events(
        redis_client,
        lambda e: e.service == "portal" and e.action == "api_read" and e.target == "/api/users",
    )
    assert event.target == "/api/users"
