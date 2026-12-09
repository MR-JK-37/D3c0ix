"""Unit tests for decoy.framework.service.DecoyService.

Uses a trivial concrete subclass; no network required. Verifies
connection-limit enforcement (admit/release semantics) and health().
"""

from __future__ import annotations

import pytest
import redis.asyncio as redis_asyncio

from decoy.framework.service import DecoyService

TEST_REDIS_URL = "redis://127.0.0.1:6379/0"


class _TrivialService(DecoyService):
    async def start(self) -> None:
        self._running = True

    async def stop(self) -> None:
        self._running = False


@pytest.fixture
def service():
    client = redis_asyncio.from_url(TEST_REDIS_URL)
    svc = _TrivialService("trivial", max_connections=2, max_session_seconds=1.0, stream=None)
    # Replace the auto-created stream's client so we don't leak real
    # connections for a fixture that never calls emit().
    svc._stream._client = client
    yield svc


@pytest.mark.asyncio
async def test_health_snapshot_fields(service):
    health = service.health()
    assert health["name"] == "trivial"
    assert health["running"] is False
    assert health["active_connections"] == 0
    assert health["max_connections"] == 2
    assert health["max_session_seconds"] == 1.0


@pytest.mark.asyncio
async def test_start_sets_running(service):
    await service.start()
    assert service.running is True
    health = service.health()
    assert health["running"] is True
    await service.stop()
    assert service.running is False


def test_connection_admitted_enforces_max_connections(service):
    assert service.connection_admitted() is True
    assert service.active_connections == 1
    assert service.connection_admitted() is True
    assert service.active_connections == 2

    # At capacity: further admits must be rejected and must NOT increment.
    assert service.connection_admitted() is False
    assert service.active_connections == 2


def test_connection_released_decrements_and_floors_at_zero(service):
    service.connection_admitted()
    service.connection_admitted()
    assert service.active_connections == 2

    service.connection_released()
    assert service.active_connections == 1

    service.connection_released()
    assert service.active_connections == 0

    # Must never go negative.
    service.connection_released()
    assert service.active_connections == 0


def test_release_frees_capacity_for_new_admit(service):
    service.connection_admitted()
    service.connection_admitted()
    assert service.connection_admitted() is False

    service.connection_released()
    assert service.connection_admitted() is True
    assert service.active_connections == 2


@pytest.mark.asyncio
async def test_run_with_session_limit_cancels_long_running_coro(service):
    import asyncio

    async def never_ends():
        await asyncio.sleep(100)

    service.max_session_seconds = 0.05
    # Should return promptly (swallowing the TimeoutError) rather than
    # waiting for the full 100 seconds.
    await asyncio.wait_for(service.run_with_session_limit(never_ends()), timeout=2.0)
