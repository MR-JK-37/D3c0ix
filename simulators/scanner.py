"""Benign scanning/recon simulator (Phase 5).

Drives one correlated "session" of rapid probing against the decoy
portal: the same opaque session cookie is reused across >=10 distinct
request targets within a few seconds, which is exactly the shape
`analysis/rules/corpus/scanning_recon.yaml` is designed to catch (>=10
distinct `target` values from one session within 30 seconds).

This is project-written benign Python, imitating attacker *shape* only —
it never does anything beyond issuing real HTTP GETs against this
project's own decoy portal running in the same process/lab stack.
"""

from __future__ import annotations

from dataclasses import dataclass

from simulators._portal_client import new_portal_client, reconstruct_portal_session_id
from simulators.ground_truth import record_ground_truth

SCENARIO_CATEGORY = "scanning_recon"

# >=10 distinct targets required by the rule; probe a few more for margin.
ACCOUNT_IDS = [f"acct-scan-{i:03d}" for i in range(1, 9)]  # 8 distinct account targets


@dataclass
class ScannerResult:
    session_id: str
    events_sent: int


async def run_scanner_session(
    *,
    host: str,
    port: int,
    scenario: str,
    ground_truth_path,
    client_source: str = "127.0.0.1",
) -> ScannerResult:
    """Run one scanner "session": >=11 distinct-target requests against
    the decoy portal using one shared correlation cookie, then record
    ground truth for that session as `scanning_recon`/attack."""
    events_sent = 0
    async with new_portal_client(host, port) as client:
        resp = await client.get("/")
        events_sent += 1
        assert resp.status_code == 200

        session_id = reconstruct_portal_session_id(client, client_source=client_source)

        resp = await client.get("/login")
        events_sent += 1

        resp = await client.get("/api/users")
        events_sent += 1

        for account_id in ACCOUNT_IDS:
            await client.get(f"/api/accounts/{account_id}")
            events_sent += 1

    record_ground_truth(
        scenario,
        session_id,
        SCENARIO_CATEGORY,
        True,
        path=ground_truth_path,
    )

    return ScannerResult(session_id=session_id, events_sent=events_sent)
