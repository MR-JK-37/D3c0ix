"""Real-socket tests for decoy.adb.server.ADBServer.

No mocking of the protocol: a real TCP socket is opened against a real
running ADBServer instance, and real 24-byte-header ADB frames are built
and parsed by hand (independently of decoy.adb.server's own
build_frame/parse_header, so a bug in those helpers can't hide a protocol
mismatch). Events are verified by draining the real Redis stream.
"""

from __future__ import annotations

import asyncio
import socket
import struct
import zlib

import pytest
import pytest_asyncio

from decoy.adb.server import ADBServer
from server.ingest.stream import EVENTS_STREAM
from shared.events import Event

ADB_TEST_HOST = "127.0.0.1"
ADB_TEST_PORT = 8070

FRAME_HEADER = struct.Struct("<4sIIIII")


def build_test_frame(command: bytes, arg0: int, arg1: int, payload: bytes = b"") -> bytes:
    magic = struct.unpack("<I", command)[0] ^ 0xFFFFFFFF
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = FRAME_HEADER.pack(command, arg0, arg1, len(payload), crc, magic)
    return header + payload


def parse_test_frame_header(raw: bytes) -> tuple[bytes, int, int, int, int, int]:
    return FRAME_HEADER.unpack(raw)


async def _drain_events(redis_client, predicate, timeout: float = 5.0) -> Event:
    """Poll the real Redis stream until an Event matching `predicate` is
    found, or raise after `timeout` seconds."""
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
async def adb_service(redis_client):
    service = ADBServer(host=ADB_TEST_HOST, port=ADB_TEST_PORT, redis_url=None)
    service._stream._client = redis_client
    await service.start()
    yield service
    await service.stop()
    await service.close()


@pytest.mark.asyncio
async def test_cnxn_handshake_returns_real_cnxn_frame_and_logs_event(adb_service, redis_client):
    sock = await asyncio.to_thread(socket.create_connection, (ADB_TEST_HOST, ADB_TEST_PORT), 5)
    try:
        banner = b"host::features=cmd,shell_v2\x00"
        await asyncio.to_thread(sock.sendall, build_test_frame(b"CNXN", 0x01000000, 4096, banner))

        header_raw = await asyncio.to_thread(_recv_exact, sock, 24)
        command, arg0, _arg1, data_len, _crc, magic = parse_test_frame_header(header_raw)
        assert command == b"CNXN"
        # magic must be command XOR 0xFFFFFFFF, exactly per the real ADB
        # wire protocol.
        assert magic == (struct.unpack("<I", command)[0] ^ 0xFFFFFFFF)
        assert arg0 == 0x01000000

        payload = await asyncio.to_thread(_recv_exact, sock, data_len) if data_len else b""
        assert b"device::" in payload
        # Never echoes back a real device identity.
        assert b"decoy" in payload.lower()
    finally:
        sock.close()

    event = await _drain_events(redis_client, lambda e: e.service == "adb" and e.action == "adb_connect")
    assert event.target == "CNXN"


@pytest.mark.asyncio
async def test_open_shell_request_is_never_executed_and_returns_clse(adb_service, redis_client):
    sock = await asyncio.to_thread(socket.create_connection, (ADB_TEST_HOST, ADB_TEST_PORT), 5)
    try:
        requested_service = b"shell:id\x00"
        local_id = 42
        await asyncio.to_thread(sock.sendall, build_test_frame(b"OPEN", local_id, 0, requested_service))

        header_raw = await asyncio.to_thread(_recv_exact, sock, 24)
        command, _arg0, arg1, data_len, _crc, magic = parse_test_frame_header(header_raw)
        assert command == b"CLSE"
        assert magic == (struct.unpack("<I", b"CLSE")[0] ^ 0xFFFFFFFF)
        # The remote (our) CLSE echoes the peer's local_id as arg1 per
        # protocol convention for closing that stream.
        assert arg1 == local_id
        assert data_len == 0
    finally:
        sock.close()

    event = await _drain_events(
        redis_client, lambda e: e.service == "adb" and e.action == "adb_shell_request"
    )
    assert "id" in event.target
    assert event.target == "shell:id"

    # Never executed: the implementation module neither imports subprocess
    # nor calls os.system/eval/exec anywhere in its actual code (comments/
    # docstrings describing this safety guarantee legitimately contain
    # these words, so check line-by-line and skip comment/docstring text).
    import inspect

    import decoy.adb.server as adb_module

    source = inspect.getsource(adb_module)
    assert "import subprocess" not in source
    assert "from subprocess" not in source
    for line in source.splitlines():
        code = line.split("#", 1)[0]
        for forbidden in ("os.system(", "eval(", "exec("):
            assert forbidden not in code, f"found forbidden execution primitive in: {line!r}"


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    if n == 0:
        return b""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed before receiving expected bytes")
        buf += chunk
    return buf
