# D3c0ix

D3c0ix is a deception-based interactive honeypot platform built to satisfy
hackathon problem statement **PS03 — "Intelligent Interactive Honeypot for
Cyber Threat Detection and Behavioural Analysis."** Decoy services simulate
real targets and capture every attacker interaction as a structured event; a
behavioural analysis pipeline classifies sessions, scores risk, and surfaces
novel/suspicious patterns; a React + TypeScript dashboard visualises sessions,
campaigns, live events, and platform-level detection metrics. The platform runs
entirely in an isolated lab environment for research and demonstration purposes.

## Status (P0 Complete)

All 8 PS03 items, the end-to-end `Decoy -> Logs -> Behaviour -> Risk` pipeline,
the automated evaluation harness, the FastAPI Read API, the React dashboard,
and `docker-compose.yml` are implemented and verified. See
[docs/ps03-traceability.md](docs/ps03-traceability.md),
[docs/ps03-metrics-report.md](docs/ps03-metrics-report.md), and
[docs/PROGRESS.md](docs/PROGRESS.md).

**Not yet implemented (P1–P3 mobile / extended scope):**

- Android Guard client (`/android`)
- `honey_phone` (Redroid + Frida) and `c2` / `phishing_browser` services
- ML models trained on external malware/URL datasets (`/ml`)

## Quickstart (under 30 minutes)

### 1. Run the isolated Docker stack

```bash
docker compose up --build
```

Services exposed on `127.0.0.1` only:
- Dashboard UI: `http://127.0.0.1:3000`
- FastAPI Read API: `http://127.0.0.1:8000/docs`
- Decoy Portal & API: `http://127.0.0.1:8080`
- Decoy ADB-over-TCP: `127.0.0.1:15037`
- Decoy DNS sinkhole (UDP): `127.0.0.1:5353`
- Decoy TCP catch-all: `127.0.0.1:9999`

Emergency decoy kill switch (halts all decoy containers while preserving DB/Redis evidence):

```bash
./infra/kill_switch.sh
```

### 2. Run the PS03 evaluation harness & test suite locally

```bash
.venv/bin/python -m pytest tests/ -v
.venv/bin/python -m evaluation.harness --scenario smoke
```
