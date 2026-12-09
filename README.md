# D3c0ix

D3c0ix is a deception-based interactive honeypot platform built to satisfy
hackathon problem statement **PS03 — "Intelligent Interactive Honeypot for
Cyber Threat Detection and Behavioural Analysis."** Decoy services simulate
real targets and capture every attacker interaction as a structured event; a
behavioural analysis pipeline classifies sessions, scores risk, and surfaces
novel/suspicious patterns; a dashboard visualises sessions, campaigns, and
platform-level detection metrics. The platform is designed to run entirely in
an isolated lab environment for research and demonstration purposes.

## Status

This is an **early-stage build**. Phase 0 (this commit) is git hygiene and
documentation only — no application code exists yet. Current scope is P0:
PS03 core (event model, decoy services, ingestion, analysis, API, dashboard —
all planned, see `docs/architecture.md` and `docs/PROGRESS.md`).

**Explicitly NOT YET IMPLEMENTED:**

- Android client / `honey_phone`
- C2 emulator
- ML models trained on real-world datasets (any scoring in P0 is rule-based /
  heuristic, not ML-on-real-data)
- Decoy services, ingestion pipeline, analysis workers, API, and dashboard
  (all planned per `docs/architecture.md`, none implemented yet)

See `docs/PROGRESS.md` for what has actually been done so far and what's next.

## Quickstart

No runnable stack exists yet — there is no `docker-compose.yml`, no FastAPI
app, and no decoy services in this repository as of this commit. This section
will be filled in with real run instructions once the Phase 1 ingestion
pipeline and a `docker-compose.yml` exist. Do not expect `docker compose up`
to work yet.
