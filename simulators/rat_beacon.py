"""Benign RAT/C2-beacon-shaped simulator (Phase 5).

**Scope note (read before extending):** a real mobile RAT/C2 beacon
needs the Android client / `honey_phone` (P2) and a C2 emulator, neither
of which exist yet in this P0 scope (see `README.md`'s Status section
and `analysis/rules/dsl.py`'s module docstring — mobile-malware
categories like banking trojan / RAT C2 / SMS stealer are explicitly out
of scope for P0 and no rule emits them). This simulator only exercises
what P0's actually-running decoys can observe:

1. The ADB decoy's real wire protocol (`decoy/adb/server.py`): a `CNXN`
   handshake followed by an `OPEN shell:<plausible-RAT-command>` request.
   The decoy never executes anything (verified in Phase 2), and no rule
   in the Phase 3 corpus currently classifies ADB-only interactions into
   any attack category — so this part is NOT given a ground-truth
   attack label; it is logged/counted as real traffic sent, but is
   intentionally excluded from classification-accuracy ground truth,
   since there is nothing in Phase 3 that could correctly classify it.
2. A SEPARATE portal `POST /login` carrying an injection-style payload in
   the submitted credentials, which legitimately triggers
   `analysis/rules/corpus/injection.yaml` (payload_preview regex match)
   — THIS part is given the `injection` ground-truth label.

Project-written benign Python imitating attacker *shape* only, against
this project's own decoy services in the same lab stack. No subprocess,
`eval`, or filesystem access is ever attempted against the ADB decoy —
only the wire-protocol bytes themselves are sent.
"""

from __future__ import annotations

import asyncio
import struct
import zlib
from dataclasses import dataclass

from simulators._portal_client import new_portal_client, reconstruct_portal_session_id
from simulators.ground_truth import record_ground_truth

SCENARIO_CATEGORY = "injection"

# Mirrors decoy/adb/server.py's frame constants independently (this is a
# traffic-generating simulator, not a protocol-conformance test, so
# reuse is fine here — unlike tests/test_decoy_adb.py, which deliberately
# re-derives the wire format independently of the implementation).
_FRAME_HEADER_STRUCT = struct.Struct("<4sIIIII")
_A_CNXN = b"CNXN"
_A_OPEN = b"OPEN"
_ADB_VERSION = 0x01000000
_MAX_PAYLOAD = 4096

# A plausible RAT-style shell command string (never actually executed by
# the decoy — see module docstring).
_PLAUSIBLE_RAT_COMMAND = b"shell:pm list packages\x00"

# An injection-style payload sent as the portal login username, matching
# analysis/rules/corpus/injection.yaml's regex (union select / stacked
# DROP TABLE / command substitution / pipe-to-cat chaining).
_INJECTION_USERNAME = "admin' UNION SELECT token FROM sessions-- "
_INJECTION_PASSWORD = "x"


def _build_frame(command: bytes, arg0: int, arg1: int, payload: bytes = b"") -> bytes:
    magic = struct.unpack("<I", command)[0] ^ 0xFFFFFFFF
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = _FRAME_HEADER_STRUCT.pack(command, arg0, arg1, len(payload), crc, magic)
    return header + payload


@dataclass
class RatBeaconResult:
    adb_events_sent: int
    injection_session_id: str
    injection_events_sent: int


async def _run_adb_handshake(host: str, port: int) -> int:
    """Open a real TCP connection to the ADB decoy, send a CNXN handshake
    and an OPEN shell: request, then close. Returns the number of frames
    sent (== events the decoy is expected to log: adb_connect +
    adb_shell_request)."""
    reader, writer = await asyncio.open_connection(host, port)
    try:
        # Deliberately NOT null-terminated: decoy/adb/server.py's
        # `_handle_cnxn` logs the raw CNXN banner verbatim (unlike
        # `_handle_open`, which rstrips trailing NULs before logging), and
        # Postgres's UTF8 encoding rejects embedded NUL bytes (0x00) — a
        # real latent edge case found while building this simulator. A
        # real ADB client's CNXN banner is also not NUL-padded in
        # practice, so omitting it here is both correct protocol shape
        # and avoids that storage edge case.
        writer.write(_build_frame(_A_CNXN, _ADB_VERSION, _MAX_PAYLOAD, b"host::decoy-rat-sim"))
        await writer.drain()
        # Read the decoy's fake CNXN reply (24-byte header + payload).
        header = await reader.readexactly(_FRAME_HEADER_STRUCT.size)
        _cmd, _a0, _a1, data_len, _crc, _magic = _FRAME_HEADER_STRUCT.unpack(header)
        if data_len:
            await reader.readexactly(data_len)

        writer.write(_build_frame(_A_OPEN, 1, 0, _PLAUSIBLE_RAT_COMMAND))
        await writer.drain()
        # Decoy replies CLSE and the handler loop breaks — read it so the
        # connection closes cleanly rather than being reset.
        header = await reader.readexactly(_FRAME_HEADER_STRUCT.size)
        _cmd, _a0, _a1, data_len, _crc, _magic = _FRAME_HEADER_STRUCT.unpack(header)
        if data_len:
            await reader.readexactly(data_len)
    finally:
        writer.close()
    return 2  # adb_connect + adb_shell_request


async def run_rat_beacon_session(
    *,
    adb_host: str,
    adb_port: int,
    portal_host: str,
    portal_port: int,
    scenario: str,
    ground_truth_path,
    client_source: str = "127.0.0.1",
) -> RatBeaconResult:
    """Run one RAT-beacon-shaped simulator iteration: an ADB handshake +
    shell request (not ground-truthed, see module docstring), plus a
    separate portal login carrying an injection payload (ground-truthed
    as `injection`/attack)."""
    adb_events_sent = await _run_adb_handshake(adb_host, adb_port)

    injection_events_sent = 0
    async with new_portal_client(portal_host, portal_port) as client:
        resp = await client.post(
            "/login", data={"username": _INJECTION_USERNAME, "password": _INJECTION_PASSWORD}
        )
        injection_events_sent += 1
        assert resp.status_code == 401
        injection_session_id = reconstruct_portal_session_id(client, client_source=client_source)

    record_ground_truth(
        scenario,
        injection_session_id,
        SCENARIO_CATEGORY,
        True,
        path=ground_truth_path,
    )

    return RatBeaconResult(
        adb_events_sent=adb_events_sent,
        injection_session_id=injection_session_id,
        injection_events_sent=injection_events_sent,
    )
