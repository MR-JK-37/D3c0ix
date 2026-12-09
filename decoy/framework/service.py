"""Abstract base class for all D3c0ix decoy services (PS03 item 1).

Every decoy service is strictly passive/defensive:

- It only ever accepts connections/requests, logs what it saw, and
  responds with harmless/fake data.
- It NEVER executes anything it receives.
- It NEVER opens outbound connections to anything other than the local
  Redis stream used for event logging.
- It NEVER forwards traffic anywhere real.

Concrete subclasses implement `start()`/`stop()` (enforced abstract
methods) and a transport-specific `handle(...)` method. `handle`'s
signature necessarily varies per transport (an asyncio stream pair for
TCP services, a FastAPI request for the HTTP portal, a UDP datagram for
the DNS sinkhole, ...), so it is a documented convention rather than a
literally-overridden abstract method with a fixed signature: making it
abstract with one fixed signature would force every subclass to adopt an
artificial signature that does not match its real transport.
"""

from __future__ import annotations

import abc
import asyncio
import os
from collections.abc import Coroutine
from typing import Any

from server.ingest.stream import EventStream
from shared.events import Event


def get_default_redis_url() -> str:
    return os.environ.get("REDIS_URL", "redis://127.0.0.1:6379")


class DecoyService(abc.ABC):
    """Base class providing shared resource-limit enforcement, event
    emission, and health reporting for all decoy services.

    Subclasses MUST call `super().__init__(...)` and are expected to:
      * increment `self._active_connections` when a new connection/session
        starts and decrement it when it ends (in a `finally` block);
      * call `self._reject_if_over_limit(...)` (or inline the same check)
        before accepting a new connection, emitting a
        `connection_rejected_limit` event and closing immediately when at
        capacity;
      * wrap any per-connection work in `asyncio.wait_for(..., timeout=
        self.max_session_seconds)` so a session is forcibly closed after
        the configured limit.
    """

    def __init__(
        self,
        name: str,
        *,
        max_connections: int = 50,
        max_session_seconds: float = 30.0,
        redis_url: str | None = None,
        stream: EventStream | None = None,
    ) -> None:
        self._name = name
        self.max_connections = max_connections
        self.max_session_seconds = max_session_seconds
        self._active_connections = 0
        self._running = False
        self._stream = stream or EventStream(redis_url=redis_url or get_default_redis_url())

    @property
    def name(self) -> str:
        return self._name

    @property
    def active_connections(self) -> int:
        return self._active_connections

    @property
    def running(self) -> bool:
        return self._running

    @abc.abstractmethod
    async def start(self) -> None:
        """Start the service's listener(s). Must set `self._running = True`."""
        raise NotImplementedError

    @abc.abstractmethod
    async def stop(self) -> None:
        """Stop the service's listener(s) and release resources. Must set
        `self._running = False`."""
        raise NotImplementedError

    # `handle` is intentionally NOT declared here as an abstract method:
    # its signature is transport-specific (see module docstring). Each
    # subclass defines its own `handle(...)` (or equivalently named
    # per-connection entry point) as its connection/request handler.

    def connection_admitted(self) -> bool:
        """Return True and increment the active-connection counter if
        under `max_connections`; return False (and do NOT increment) if
        at or over capacity. Callers that get False must close the new
        connection immediately and emit a `connection_rejected_limit`
        event via `emit()`."""
        if self._active_connections >= self.max_connections:
            return False
        self._active_connections += 1
        return True

    def connection_released(self) -> None:
        """Decrement the active-connection counter. Must be called
        exactly once per successful `connection_admitted()`, typically in
        a `finally` block."""
        if self._active_connections > 0:
            self._active_connections -= 1

    async def run_with_session_limit(self, coro: Coroutine[Any, Any, Any]) -> None:
        """Run `coro` under a `max_session_seconds` timeout, forcibly
        cancelling it (and swallowing the resulting TimeoutError) if it
        runs longer than allowed."""
        try:
            await asyncio.wait_for(coro, timeout=self.max_session_seconds)
        except TimeoutError:
            return

    async def emit(self, event: Event) -> None:
        """Publish a structured Event onto the shared Redis event stream.
        This is the ONLY outbound call any decoy service makes."""
        await self._stream.publish_event(event)

    async def close(self) -> None:
        """Release the underlying Redis connection. Safe to call multiple
        times."""
        await self._stream.close()

    def health(self) -> dict[str, object]:
        """Return a small health/status snapshot for this service."""
        return {
            "name": self._name,
            "running": self._running,
            "active_connections": self._active_connections,
            "max_connections": self.max_connections,
            "max_session_seconds": self.max_session_seconds,
        }
