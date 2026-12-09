"""Decoy ADB-over-TCP server (PS03 item 1, decoy service).

Implements enough of the real ADB wire protocol to log a handshake and
any shell/push attempt, WITHOUT ever executing anything real.

ADB frame format (24-byte header + payload), per the public ADB protocol
spec:

    command   : 4 bytes, e.g. b"CNXN", b"AUTH", b"OPEN", b"OKAY", b"WRTE", b"CLSE"
    arg0      : 4 bytes, little-endian uint32
    arg1      : 4 bytes, little-endian uint32
    data_len  : 4 bytes, little-endian uint32 — length of the following payload
    data_crc32: 4 bytes, little-endian uint32
    magic     : 4 bytes, little-endian uint32 == command_as_uint32 XOR 0xFFFFFFFF
    payload   : `data_len` bytes

IMPORTANT (defensive-only guarantee): this server NEVER executes anything
it receives. It parses an incoming `CNXN` and responds with a believable
*fake* `CNXN` banner announcing a fake device identity. For any `OPEN`
frame requesting a `shell:`-style service, it logs the exact command
string that was requested (for later analysis) and replies with `CLSE`
instead of ever opening a real shell, running a subprocess, or touching
the filesystem. `AUTH` frames are logged and the connection is closed
without any real RSA challenge/response. There is no `subprocess`,
`os.system`, `eval`, or `exec` call anywhere in this module, by design.
"""

from __future__ import annotations

import asyncio
import os
import struct
import zlib

from decoy.framework.service import DecoyService
from shared.events import Event

# command (4s), arg0 (I), arg1 (I), data_len (I), data_crc32 (I), magic (I)
# = 24 bytes total, matching the real ADB wire protocol's frame header.
FRAME_HEADER_STRUCT = struct.Struct("<4sIIIII")
FRAME_HEADER_SIZE = FRAME_HEADER_STRUCT.size  # 24

A_CNXN = b"CNXN"
A_AUTH = b"AUTH"
A_OPEN = b"OPEN"
A_OKAY = b"OKAY"
A_WRTE = b"WRTE"
A_CLSE = b"CLSE"

ADB_VERSION = 0x01000000
MAX_PAYLOAD = 4096

FAKE_DEVICE_BANNER = (
    b"device::ro.product.name=decoy;ro.product.model=DecoyPhone;"
    b"ro.product.device=decoy\x00"
)


def _command_to_uint32(command: bytes) -> int:
    return struct.unpack("<I", command)[0]


def _magic_for(command: bytes) -> int:
    return _command_to_uint32(command) ^ 0xFFFFFFFF


def build_frame(command: bytes, arg0: int, arg1: int, payload: bytes = b"") -> bytes:
    """Build a correctly-framed 24-byte-header ADB frame."""
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = FRAME_HEADER_STRUCT.pack(command, arg0, arg1, len(payload), crc, _magic_for(command))
    return header + payload


def parse_header(raw: bytes) -> tuple[bytes, int, int, int, int, int]:
    """Parse the fixed 24-byte header. Returns
    (command, arg0, arg1, data_len, data_crc32, magic)."""
    return FRAME_HEADER_STRUCT.unpack(raw)


class ADBServer(DecoyService):
    """Passive decoy implementing the ADB-over-TCP wire framing.

    Never executes received commands: `OPEN` requests for a `shell:`-style
    service are logged (action="adb_shell_request") and answered with a
    `CLSE` frame; no subprocess is ever spawned.
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 5037,
        max_connections: int = 50,
        max_session_seconds: float = 30.0,
        redis_url: str | None = None,
    ) -> None:
        super().__init__(
            "adb",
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
                service="adb",
                action="connection_rejected_limit",
                target="adb",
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
        """Per-connection handler: parse frames until the peer disconnects
        or sends something we close in response to. Never executes
        anything received."""
        session_id = f"{source}:{id(writer)}"
        try:
            while True:
                header_raw = await reader.readexactly(FRAME_HEADER_SIZE)
                command, arg0, _arg1, data_len, _data_crc32, _magic = parse_header(header_raw)
                data_len = min(data_len, MAX_PAYLOAD)
                payload = b""
                if data_len:
                    payload = await reader.readexactly(data_len)

                if command == A_CNXN:
                    await self._handle_cnxn(writer, payload, session_id, source)
                elif command == A_AUTH:
                    await self._handle_auth(writer, payload, session_id, source)
                    break
                elif command == A_OPEN:
                    await self._handle_open(writer, arg0, payload, session_id, source)
                    break
                else:
                    # Any other frame type (OKAY/WRTE/CLSE/unknown) — log
                    # and stop; this decoy only needs to log the attempt.
                    event = Event.from_raw_payload(
                        session_id=session_id,
                        source=source,
                        service="adb",
                        action="adb_other_frame",
                        target=command.decode("latin-1", errors="replace"),
                        raw_payload=payload.decode("latin-1", errors="replace"),
                    )
                    await self.emit(event)
                    break
        except (asyncio.IncompleteReadError, ConnectionResetError):
            return

    async def _handle_cnxn(self, writer: asyncio.StreamWriter, payload: bytes, session_id: str, source: str) -> None:
        banner = payload.decode("latin-1", errors="replace")
        event = Event.from_raw_payload(
            session_id=session_id,
            source=source,
            service="adb",
            action="adb_connect",
            target="CNXN",
            raw_payload=banner,
        )
        await self.emit(event)

        # Respond with a believable but FAKE device identity. Never a
        # real device's banner.
        reply = build_frame(A_CNXN, ADB_VERSION, MAX_PAYLOAD, FAKE_DEVICE_BANNER)
        writer.write(reply)
        await writer.drain()

    async def _handle_auth(self, writer: asyncio.StreamWriter, payload: bytes, session_id: str, source: str) -> None:
        event = Event.from_raw_payload(
            session_id=session_id,
            source=source,
            service="adb",
            action="adb_auth_attempt",
            target="AUTH",
            raw_payload=payload.hex(),
        )
        await self.emit(event)
        # No real RSA auth is implemented. Just close.
        writer.write(build_frame(A_CLSE, 0, 0))
        await writer.drain()

    async def _handle_open(
        self, writer: asyncio.StreamWriter, local_id: int, payload: bytes, session_id: str, source: str
    ) -> None:
        requested_service = payload.rstrip(b"\x00").decode("latin-1", errors="replace")
        event = Event.from_raw_payload(
            session_id=session_id,
            source=source,
            service="adb",
            action="adb_shell_request",
            target=requested_service,
            raw_payload=requested_service,
        )
        await self.emit(event)

        # NEVER actually open a shell / run a process. Always refuse with
        # CLSE, echoing the peer's local_id as our arg1 per protocol
        # convention for a stream close.
        writer.write(build_frame(A_CLSE, 0, local_id))
        await writer.drain()


if __name__ == "__main__":

    async def _main() -> None:
        service = ADBServer(
            host=os.environ.get("ADB_HOST", "127.0.0.1"),
            port=int(os.environ.get("ADB_PORT", "5037")),
        )
        await service.start()
        print(f"decoy adb server listening on {service.host}:{service.port}")
        try:
            while True:
                await asyncio.sleep(3600)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await service.stop()
            await service.close()

    asyncio.run(_main())
