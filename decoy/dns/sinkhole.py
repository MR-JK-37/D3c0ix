"""Decoy DNS sinkhole (PS03 item 1, decoy service).

A minimal, from-scratch, hand-rolled DNS wire-format parser/responder —
no `dnslib`/`dnspython` dependency, per the project's from-scratch
policy. Binds a UDP socket (default `127.0.0.1:8053`, not the real port
53, so it doesn't need root), parses just enough of RFC 1035 to log the
queried name + qtype, and replies with a minimal, correct DNS response
that points every A-record query at a sinkhole IP (default `127.0.0.1`).

DNS message wire format (the subset implemented here):

Header (12 bytes):
    ID (2), FLAGS (2), QDCOUNT (2), ANCOUNT (2), NSCOUNT (2), ARCOUNT (2)

Question section:
    QNAME  : sequence of length-prefixed labels, terminated by a zero
             length byte (e.g. b"\\x03www\\x07example\\x03com\\x00")
    QTYPE  : 2 bytes
    QCLASS : 2 bytes

This server never forwards queries anywhere; it answers locally and only
ever talks to the local Redis stream for logging.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct

from decoy.framework.service import DecoyService
from shared.events import Event

QTYPE_A = 1
QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA"}

DEFAULT_SINKHOLE_IP = "127.0.0.1"
DEFAULT_TTL = 60


def parse_qname(data: bytes, offset: int) -> tuple[str, int]:
    """Parse a length-prefixed label sequence starting at `offset`.
    Returns (dotted_name, offset_after_qname)."""
    labels: list[str] = []
    while True:
        length = data[offset]
        offset += 1
        if length == 0:
            break
        label = data[offset : offset + length]
        labels.append(label.decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), offset


def encode_qname(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        if not label:
            continue
        encoded = label.encode("ascii", errors="replace")
        out.append(len(encoded))
        out += encoded
    out.append(0)
    return bytes(out)


def parse_query(packet: bytes) -> tuple[int, str, int, int]:
    """Parse a DNS query packet. Returns (transaction_id, qname, qtype, qclass).

    Only the first question is parsed (the overwhelming common case for
    stub-resolver queries this decoy expects to see)."""
    if len(packet) < 12:
        raise ValueError("packet too short for a DNS header")
    transaction_id, _flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("no question in query")
    qname, offset = parse_qname(packet, 12)
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    return transaction_id, qname, qtype, qclass


def build_response(transaction_id: int, qname: str, qtype: int, qclass: int, sinkhole_ip: str, ttl: int = DEFAULT_TTL) -> bytes:
    """Build a minimal, correct DNS response: header + echoed question +
    (for QTYPE A) one A answer RR pointing at `sinkhole_ip`."""
    qname_bytes = encode_qname(qname)
    answer_count = 1 if qtype == QTYPE_A else 0

    # FLAGS: QR=1 (response), Opcode=0, AA=0, TC=0, RD=0, RA=1, Z=0, RCODE=0
    flags = 0b1000000010000000
    header = struct.pack("!HHHHHH", transaction_id, flags, 1, answer_count, 0, 0)

    question = qname_bytes + struct.pack("!HH", qtype, qclass)

    answer = b""
    if answer_count:
        rdata = socket.inet_aton(sinkhole_ip)
        # Answer RR: NAME (pointer to question's QNAME at offset 12),
        # TYPE=A, CLASS=IN, TTL, RDLENGTH, RDATA
        name_ptr = struct.pack("!H", 0xC000 | 12)
        answer = name_ptr + struct.pack("!HHIH", QTYPE_A, qclass, ttl, len(rdata)) + rdata

    return header + question + answer


class _DNSProtocol(asyncio.DatagramProtocol):
    def __init__(self, service: DNSSinkhole) -> None:
        self._service = service
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._transport is not None:
            asyncio.ensure_future(self._service._on_datagram(self._transport, data, addr))

    def error_received(self, exc: Exception) -> None:  # pragma: no cover - defensive
        return


class DNSSinkhole(DecoyService):
    """Passive decoy DNS server. Answers every query locally with a
    sinkhole A-record response; never resolves or forwards anywhere."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8053,
        sinkhole_ip: str = DEFAULT_SINKHOLE_IP,
        max_connections: int = 50,
        max_session_seconds: float = 30.0,
        redis_url: str | None = None,
    ) -> None:
        super().__init__(
            "dns",
            max_connections=max_connections,
            max_session_seconds=max_session_seconds,
            redis_url=redis_url,
        )
        self.host = host
        self.port = port
        self.sinkhole_ip = sinkhole_ip
        self._transport: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _DNSProtocol(self),
            local_addr=(self.host, self.port),
        )
        self._running = True

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
        self._running = False

    async def _on_datagram(self, transport: asyncio.DatagramTransport, data: bytes, addr: tuple[str, int]) -> None:
        source = addr[0]
        session_id = f"{source}:{addr[1]}"

        if not self.connection_admitted():
            event = Event.from_raw_payload(
                session_id=session_id,
                source=source,
                service="dns",
                action="connection_rejected_limit",
                target="dns",
                raw_payload="",
            )
            await self.emit(event)
            return
        try:
            await self.run_with_session_limit(self.handle(transport, data, addr))
        finally:
            self.connection_released()

    async def handle(self, transport: asyncio.DatagramTransport, data: bytes, addr: tuple[str, int]) -> None:
        source = addr[0]
        session_id = f"{source}:{addr[1]}"
        try:
            transaction_id, qname, qtype, qclass = parse_query(data)
        except (ValueError, struct.error, IndexError):
            event = Event.from_raw_payload(
                session_id=session_id,
                source=source,
                service="dns",
                action="dns_malformed_query",
                target="",
                raw_payload=data.hex(),
            )
            await self.emit(event)
            return

        qtype_name = QTYPE_NAMES.get(qtype, str(qtype))
        event = Event.from_raw_payload(
            session_id=session_id,
            source=source,
            service="dns",
            action="dns_query",
            target=qname,
            raw_payload=qname,
            features={"qtype": qtype_name},
        )
        await self.emit(event)

        response = build_response(transaction_id, qname, qtype, qclass, self.sinkhole_ip)
        transport.sendto(response, addr)


if __name__ == "__main__":

    async def _main() -> None:
        service = DNSSinkhole(
            host=os.environ.get("DNS_HOST", "127.0.0.1"),
            port=int(os.environ.get("DNS_PORT", "8053")),
            sinkhole_ip=os.environ.get("DNS_SINKHOLE_IP", DEFAULT_SINKHOLE_IP),
        )
        await service.start()
        print(f"decoy dns sinkhole listening on udp://{service.host}:{service.port}")
        try:
            while True:
                await asyncio.sleep(3600)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await service.stop()
            await service.close()

    asyncio.run(_main())
