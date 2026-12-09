"""Real-socket tests for decoy.tcp_catchall.sniffer.TCPCatchAllSniffer.

Sends raw bytes over a real TCP socket to a real running sniffer
instance, and verifies (a) the connection is closed by the server with
no response payload, and (b) a correctly-labeled Event is published on
the real Redis stream.
"""

from __future__ import annotations

import asyncio
import socket

import pytest
import pytest_asyncio

from decoy.tcp_catchall.sniffer import TCPCatchAllSniffer
from server.ingest.stream import EVENTS_STREAM
from shared.events import Event

TCP_TEST_HOST = "127.0.0.1"
TCP_TEST_PORT = 8072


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
async def tcp_service(redis_client):
    service = TCPCatchAllSniffer(host=TCP_TEST_HOST, port=TCP_TEST_PORT, redis_url=None)
    service._stream._client = redis_client
    await service.start()
    yield service
    await service.stop()
    await service.close()


@pytest.mark.asyncio
async def test_http_looking_bytes_are_fingerprinted_and_connection_closed(tcp_service, redis_client):
    sock = await asyncio.to_thread(socket.create_connection, (TCP_TEST_HOST, TCP_TEST_PORT), 5)
    try:
        await asyncio.to_thread(sock.sendall, b"GET / HTTP/1.1\r\n\r\n")
        # Server never sends a response payload — it just logs and closes.
        remaining = await asyncio.to_thread(sock.recv, 16)
        assert remaining == b""
    finally:
        sock.close()

    event = await _drain_events(
        redis_client, lambda e: e.service == "tcp_catchall" and e.action == "connection_fingerprinted"
    )
    # Match the implementation's own labeling convention for HTTP-looking
    # traffic (decoy/tcp_catchall/sniffer.py: fingerprint() -> "http").
    assert event.target == "http"
    assert "GET / HTTP/1.1" in event.payload_preview


@pytest.mark.asyncio
async def test_unknown_binary_bytes_are_fingerprinted_unknown(tcp_service, redis_client):
    sock = await asyncio.to_thread(socket.create_connection, (TCP_TEST_HOST, TCP_TEST_PORT), 5)
    try:
        await asyncio.to_thread(sock.sendall, b"\x01\x02\x03\x04random-binary-garbage")
        remaining = await asyncio.to_thread(sock.recv, 16)
        assert remaining == b""
    finally:
        sock.close()

    event = await _drain_events(
        redis_client,
        lambda e: e.service == "tcp_catchall"
        and e.action == "connection_fingerprinted"
        and e.target == "unknown_binary",
    )
    assert event.target == "unknown_binary"
