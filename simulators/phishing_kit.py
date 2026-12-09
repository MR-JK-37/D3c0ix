"""Benign credential-stuffing simulator (Phase 5).

Drives one correlated session issuing >=5 `POST /login` attempts with
DISTINCT username:password pairs against the decoy portal, within a
short window — the exact shape `analysis/rules/corpus/credential_stuffing.yaml`
is designed to catch (>=5 distinct credential pairs, by raw payload
hash, from one session within 60 seconds).

Usernames are deliberately NOT honeytoken accounts
(`decoy/portal/honeytokens.py`) so this simulator's traffic is cleanly
attributable to `credential_stuffing` rather than also double-firing
`honeytoken_interaction` — the task that simulator is reserved for.

Project-written benign Python imitating attacker *shape* only, against
this project's own decoy portal in the same lab stack.
"""

from __future__ import annotations

from dataclasses import dataclass

from simulators._portal_client import new_portal_client, reconstruct_portal_session_id
from simulators.ground_truth import record_ground_truth

SCENARIO_CATEGORY = "credential_stuffing"

# 6 distinct, non-honeytoken username:password pairs leaked-list-style.
CREDENTIAL_PAIRS = [
    ("alice.jones", "Sunshine88"),
    ("bob.martinez", "Password!2021"),
    ("carla.nguyen", "Welcome123"),
    ("derek.obrien", "LetMeIn99"),
    ("elena.popov", "Qwerty2024"),
    ("farid.hassan", "Dragon2023!"),
]


@dataclass
class PhishingKitResult:
    session_id: str
    events_sent: int


async def run_phishing_kit_session(
    *,
    host: str,
    port: int,
    scenario: str,
    ground_truth_path,
    client_source: str = "127.0.0.1",
) -> PhishingKitResult:
    """Run one credential-stuffing session: >=5 distinct credential pairs
    against the portal login, then record ground truth for that session
    as `credential_stuffing`/attack."""
    events_sent = 0
    session_id: str | None = None

    async with new_portal_client(host, port) as client:
        for username, password in CREDENTIAL_PAIRS:
            resp = await client.post("/login", data={"username": username, "password": password})
            events_sent += 1
            assert resp.status_code == 401
            if session_id is None:
                session_id = reconstruct_portal_session_id(client, client_source=client_source)

    assert session_id is not None
    record_ground_truth(
        scenario,
        session_id,
        SCENARIO_CATEGORY,
        True,
        path=ground_truth_path,
    )

    return PhishingKitResult(session_id=session_id, events_sent=events_sent)
