"""Decoy TCP catch-all sniffer (PS03 item 1, decoy service).

Accepts any TCP connection, reads the first ~256 bytes with a short
timeout, applies a simple heuristic fingerprint of the protocol, logs a
structured Event describing what was seen, then closes the connection.
Never does anything with what it received beyond logging — no parsing
of the detected protocol beyond the heuristic, no response payload, no
forwarding anywhere.
"""

from __future__ import annotations

import asyncio
import os

from decoy.framework.service import DecoyService
from shared.events import Event

READ_BYTES = 256
READ_TIMEOUT_SECONDS = 2.0


def fingerprint(first_bytes: bytes) -> str:
    """Heuristically classify the protocol of a connection's first bytes."""
    if first_bytes.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")):
        return "http"
    if first_bytes.startswith(b"\x16\x03"):
        return "tls_client_hello"
    if first_bytes.startswith(b"SSH-"):
        return "ssh_banner"
    return "unknown_binary"


class TCPCatchAllSniffer(DecoyService):
    """Passive decoy that fingerprints and logs any inbound TCP
    connection without ever acting on, forwarding, or responding to the
    received bytes beyond the fingerprint log."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8099,
        max_connections: int = 50,
        max_session_seconds: float = 30.0,
        redis_url: str | None = None,
    ) -> None:
        super().__init__(
            "tcp_catchall",
            max_connections=max_connections,
            max_session_seconds=max_session_seconds,
            redis_url=redis_url,
        )
        self.host = host
        self.port = port
        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_connect, self.host, self.port)
        self._running = True

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        self._running = False

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        source = peer[0] if peer else "unknown"

        if not self.connection_admitted():
            event = Event.from_raw_payload(
                session_id=f"{source}:over-limit",
                source=source,
                service="tcp_catchall",
                action="connection_rejected_limit",
                target="tcp_catchall",
                raw_payload="",
            )
            await self.emit(event)
            writer.close()
            return

        try:
            await self.run_with_session_limit(self.handle(reader, writer, source))
        finally:
            self.connection_released()
            if not writer.is_closing():
                writer.close()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, source: str) -> None:
        session_id = f"{source}:{id(writer)}"
        try:
            first_bytes = await asyncio.wait_for(reader.read(READ_BYTES), timeout=READ_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            first_bytes = b""

        protocol = fingerprint(first_bytes)
        event = Event.from_raw_payload(
            session_id=session_id,
            source=source,
            service="tcp_catchall",
            action="connection_fingerprinted",
            target=protocol,
            raw_payload=first_bytes.decode("latin-1", errors="replace"),
            features={"first_bytes_hex": first_bytes[:64].hex()},
        )
        await self.emit(event)
        # Deliberately no response payload — just log and close.


if __name__ == "__main__":

    async def _main() -> None:
        service = TCPCatchAllSniffer(
            host=os.environ.get("TCP_CATCHALL_HOST", "127.0.0.1"),
            port=int(os.environ.get("TCP_CATCHALL_PORT", "8099")),
        )
        await service.start()
        print(f"decoy tcp catch-all listening on {service.host}:{service.port}")
        try:
            while True:
                await asyncio.sleep(3600)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await service.stop()
            await service.close()

    asyncio.run(_main())
