"""Benign-user simulator (Phase 5).

Drives one correlated session of normal-looking, human-paced traffic
against the decoy portal: a handful of page views, a single login
attempt (own invented credentials — not a honeytoken, not repeated), and
a couple of API reads, with slow human-like inter-arrival delays. This
is the false-positive-rate control group: ground truth is recorded as
`is_attack=False` for every session this simulator produces.

Tuned (and verified empirically, see `tests/test_evaluation.py` and the
manual tuning check in `evaluation/harness.py`) to stay well clear of
every Phase 3 rule's threshold:

- `brute_force` / `credential_stuffing` need >=5 login attempts; this
  simulator makes exactly 1.
- `scanning_recon` needs >=10 distinct targets in 30s; this simulator
  touches 4 distinct targets (`/`, `/login`, `/api/users`,
  `/api/accounts/<fixed-id>`), spread across several seconds.
- `abnormal_request_rate` needs >=20 events in 10s; this simulator sends
  5 events total, spaced hundreds of milliseconds apart.
- `honeytoken_interaction` / `injection` need, respectively, a honeytoken
  username or an injection-shaped payload; this simulator's username and
  payloads are plain, benign strings.

Project-written benign Python, against this project's own decoy portal
in the same lab stack.
"""

from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass

from simulators._portal_client import new_portal_client, reconstruct_portal_session_id
from simulators.ground_truth import record_ground_truth

FIXED_ACCOUNT_TARGET = "acct-1001"


@dataclass
class BenignUserResult:
    session_id: str
    events_sent: int


async def run_benign_user_session(
    *,
    host: str,
    port: int,
    scenario: str,
    ground_truth_path,
    rng: random.Random,
    client_source: str = "127.0.0.1",
) -> BenignUserResult:
    """Run one benign-user session: a handful of human-paced requests,
    then record ground truth for that session as benign
    (`is_attack=False`)."""
    events_sent = 0

    async def human_pause() -> None:
        await asyncio.sleep(rng.uniform(0.15, 0.45))

    async with new_portal_client(host, port) as client:
        resp = await client.get("/")
        events_sent += 1
        assert resp.status_code == 200
        session_id = reconstruct_portal_session_id(client, client_source=client_source)
        await human_pause()

        await client.get("/login")
        events_sent += 1
        await human_pause()

        username = f"realuser{rng.randint(1000, 9999)}"
        password = f"MyOwnPass{rng.randint(10, 99)}!"
        resp = await client.post("/login", data={"username": username, "password": password})
        events_sent += 1
        assert resp.status_code == 401
        await human_pause()

        await client.get("/api/users")
        events_sent += 1
        await human_pause()

        await client.get(f"/api/accounts/{FIXED_ACCOUNT_TARGET}")
        events_sent += 1

    record_ground_truth(
        scenario,
        session_id,
        None,
        False,
        path=ground_truth_path,
    )

    return BenignUserResult(session_id=session_id, events_sent=events_sent)
