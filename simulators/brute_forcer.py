"""Benign brute-force simulator (Phase 5).

Drives one correlated session issuing >=5 failed `POST /login` attempts
against the SAME username with different wrong passwords, within a short
window — the exact shape `analysis/rules/corpus/brute_force.yaml` is
designed to catch (>=5 failed, non-honeytoken `login_attempt` events from
one session within 60 seconds).

Project-written benign Python imitating attacker *shape* only, against
this project's own decoy portal in the same lab stack.
"""

from __future__ import annotations

from dataclasses import dataclass

from simulators._portal_client import new_portal_client, reconstruct_portal_session_id
from simulators.ground_truth import record_ground_truth

SCENARIO_CATEGORY = "brute_force"

# Deliberately NOT a honeytoken username (decoy/portal/honeytokens.py) so
# this doesn't double-fire honeytoken_interaction instead of brute_force.
TARGET_USERNAME = "bruteforce_target_user"
WRONG_PASSWORDS = [
    "Password1!",
    "Password2!",
    "Password3!",
    "Password4!",
    "Password5!",
    "Password6!",
]


@dataclass
class BruteForcerResult:
    session_id: str
    events_sent: int


async def run_brute_forcer_session(
    *,
    host: str,
    port: int,
    scenario: str,
    ground_truth_path,
    client_source: str = "127.0.0.1",
) -> BruteForcerResult:
    """Run one brute-force session: >=5 failed login attempts against the
    same username, then record ground truth for that session as
    `brute_force`/attack."""
    events_sent = 0
    session_id: str | None = None

    async with new_portal_client(host, port) as client:
        for password in WRONG_PASSWORDS:
            resp = await client.post(
                "/login", data={"username": TARGET_USERNAME, "password": password}
            )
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

    return BruteForcerResult(session_id=session_id, events_sent=events_sent)
