"""Scenario configuration for the Phase 5 evaluation harness.

A `Scenario` is a reproducible (fixed-seed) description of which
simulators run, how many independent sessions each one drives, and
which (non-default, test-only) ports the in-process decoy services bind
to for this run. `evaluation.harness.run_scenario` is the only consumer.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class SimulatorSpec(BaseModel):
    """One simulator's participation in a scenario: which simulator, and
    how many independent sessions/iterations of it to run."""

    name: str
    count: int = Field(ge=1)


class Scenario(BaseModel):
    """Full, reproducible configuration for one evaluation harness run."""

    name: str
    seed: int = 1337

    portal_host: str = "127.0.0.1"
    portal_port: int = 18180
    adb_host: str = "127.0.0.1"
    adb_port: int = 18181
    dns_host: str = "127.0.0.1"
    dns_port: int = 18182
    tcp_host: str = "127.0.0.1"
    tcp_port: int = 18183

    simulators: list[SimulatorSpec]

    # Max time to wait for the ingest consumer to drain every event the
    # simulators report having sent, and separately for the full
    # analysis pipeline (classification/clustering/novelty/risk) to run.
    drain_timeout_seconds: float = 20.0

    # Max concurrent simulator sessions run at once (bounds wall-clock
    # time without serializing everything).
    max_concurrency: int = 6


SMOKE_SCENARIO = Scenario(
    name="smoke",
    seed=1337,
    simulators=[
        SimulatorSpec(name="scanner", count=2),
        SimulatorSpec(name="brute_forcer", count=2),
        SimulatorSpec(name="phishing_kit", count=2),
        SimulatorSpec(name="rat_beacon", count=2),
        SimulatorSpec(name="benign_user", count=5),
    ],
)

FULL_SCENARIO = Scenario(
    name="full",
    seed=20260401,
    simulators=[
        SimulatorSpec(name="scanner", count=5),
        SimulatorSpec(name="brute_forcer", count=5),
        SimulatorSpec(name="phishing_kit", count=5),
        SimulatorSpec(name="rat_beacon", count=5),
        SimulatorSpec(name="benign_user", count=15),
    ],
    drain_timeout_seconds=40.0,
)

SCENARIOS: dict[str, Scenario] = {
    "smoke": SMOKE_SCENARIO,
    "full": FULL_SCENARIO,
}


def get_scenario(name: str) -> Scenario:
    try:
        return SCENARIOS[name]
    except KeyError as exc:
        raise ValueError(f"unknown scenario {name!r}; known: {sorted(SCENARIOS)}") from exc
