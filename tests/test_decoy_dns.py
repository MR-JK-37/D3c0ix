"""Real-socket tests for decoy.dns.sinkhole.DNSSinkhole.

A hand-crafted real DNS query packet is sent over a real UDP socket to a
real running DNSSinkhole instance; the response is parsed by hand
(independently of the module's own parse_query/build_response) to verify
it is a correct, standards-shaped DNS response pointing at the sinkhole
IP. Events are verified by draining the real Redis stream.
"""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest
import pytest_asyncio

from decoy.dns.sinkhole import DEFAULT_SINKHOLE_IP, DNSSinkhole
from server.ingest.stream import EVENTS_STREAM
from shared.events import Event

DNS_TEST_HOST = "127.0.0.1"
DNS_TEST_PORT = 8071
QUERY_NAME = "evil.example.test"


def build_test_query(transaction_id: int, name: str, qtype: int = 1, qclass: int = 1) -> bytes:
    flags = 0b0000000100000000  # standard query, RD=1
    header = struct.pack("!HHHHHH", transaction_id, flags, 1, 0, 0, 0)
    qname = bytearray()
    for label in name.split("."):
        encoded = label.encode("ascii")
        qname.append(len(encoded))
        qname += encoded
    qname.append(0)
    question = bytes(qname) + struct.pack("!HH", qtype, qclass)
    return header + question


def parse_test_qname(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    while True:
        length = data[offset]
        offset += 1
        if length == 0:
            break
        labels.append(data[offset : offset + length].decode("ascii"))
        offset += length
    return ".".join(labels), offset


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
async def dns_service(redis_client):
    service = DNSSinkhole(host=DNS_TEST_HOST, port=DNS_TEST_PORT, redis_url=None)
    service._stream._client = redis_client
    await service.start()
    yield service
    await service.stop()
    await service.close()


@pytest.mark.asyncio
async def test_a_record_query_returns_sinkhole_answer_and_logs_event(dns_service, redis_client):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    try:
        transaction_id = 0xBEEF
        query = build_test_query(transaction_id, QUERY_NAME, qtype=1, qclass=1)
        await asyncio.to_thread(sock.sendto, query, (DNS_TEST_HOST, DNS_TEST_PORT))
        response, _addr = await asyncio.to_thread(sock.recvfrom, 512)
    finally:
        sock.close()

    resp_id, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", response[:12])
    assert resp_id == transaction_id
    # QR=1 (response bit set), RA=1 (recursion available), RCODE=0 (no error).
    assert (flags >> 15) & 0x1 == 1
    assert (flags >> 7) & 0x1 == 1
    assert flags & 0xF == 0
    assert qdcount == 1
    assert ancount == 1

    qname, offset = parse_test_qname(response, 12)
    assert qname == QUERY_NAME
    qtype, qclass = struct.unpack("!HH", response[offset : offset + 4])
    assert qtype == 1
    assert qclass == 1
    offset += 4

    # Answer RR: NAME is a pointer (top two bits set), then TYPE/CLASS/TTL/RDLENGTH/RDATA.
    name_ptr = struct.unpack("!H", response[offset : offset + 2])[0]
    assert name_ptr & 0xC000 == 0xC000
    offset += 2
    ans_type, ans_class, _ttl, rdlength = struct.unpack("!HHIH", response[offset : offset + 10])
    offset += 10
    assert ans_type == 1
    assert ans_class == 1
    assert rdlength == 4
    rdata = response[offset : offset + 4]
    assert socket.inet_ntoa(rdata) == DEFAULT_SINKHOLE_IP

    event = await _drain_events(
        redis_client, lambda e: e.service == "dns" and e.action == "dns_query" and e.target == QUERY_NAME
    )
    assert event.target == QUERY_NAME
    assert event.features.get("qtype") == "A"
