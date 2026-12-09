# D3c0ix Architecture (Planned — Phase 0)

This document describes the planned architecture for D3c0ix as of Phase 0.
Nothing described here is implemented yet; this is the design that Phase 1+
will build toward. See `docs/PROGRESS.md` for actual implementation status
and `docs/ps03-traceability.md` for the mapping to PS03 requirements.

## Overview

D3c0ix is a deception platform built around one core idea: every attacker
interaction with a decoy becomes a structured `Event`, events are streamed
through a durable queue into a relational store, and a set of analysis
workers turn raw events into sessions, classifications, risk scores, and
campaign clusters that a read-only API exposes to a dashboard.

### Component diagram

```
 ┌───────────────────────────────────────────────────────────────────┐
 │                         DECOY SERVICES                              │
 │  ┌───────────┐ ┌──────────┐ ┌─────────────┐ ┌─────┐ ┌───────────┐  │
 │  │  Portal   │ │   API    │ │ ADB-protocol│ │ DNS │ │   TCP     │  │
 │  │  decoy    │ │  decoy   │ │   decoy     │ │sink-│ │ catch-all │  │
 │  │(web login)│ │ (fake    │ │ (fake ADB   │ │hole │ │  decoy    │  │
 │  │           │ │  REST)   │ │  server)    │ │     │ │           │  │
 │  └─────┬─────┘ └────┬─────┘ └──────┬──────┘ └──┬──┘ └─────┬─────┘  │
 │        │            │              │            │          │        │
 │        └────────────┴──────────────┴────────────┴──────────┘        │
 │                           emits Event records                       │
 └───────────────────────────────┬───────────────────────────────────┘
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │   REDIS STREAMS          │
                    │   (ingest layer)         │
                    │   stream: events.raw     │
                    │   consumer group:        │
                    │     ingest-cg            │
                    └────────────┬─────────────┘
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │  Async ingest consumer   │
                    │  (XREADGROUP loop)       │
                    │  validates + persists    │
                    └────────────┬─────────────┘
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │      POSTGRESQL          │
                    │  tables: sessions,       │
                    │          events          │
                    └────────────┬─────────────┘
                                  │
               ┌──────────────────┴───────────────────┐
               ▼                                       ▼
   ┌───────────────────────┐              ┌───────────────────────┐
   │   ANALYSIS WORKERS      │              │  (same Postgres,       │
   │  - rule engine           │─────────────▶  read + write)         │
   │  - behaviour/novelty     │  writes to  │  tables: classifi-     │
   │    scoring                │  Postgres   │  cations, risk_scores,│
   │  - risk scoring           │              │  campaigns             │
   └───────────────────────┘              └───────────────────────┘
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │     FASTAPI READ API     │
                    │  /sessions /events        │
                    │  /risk /classification    │
                    │  /campaigns /metrics       │
                    └────────────┬─────────────┘
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │  REACT / TYPESCRIPT      │
                    │     DASHBOARD            │
                    └─────────────────────────┘
```

## Flow description

1. **Decoy services** (portal, API, ADB-protocol decoy, DNS sinkhole, TCP
   catch-all) each simulate a plausible real service. Every inbound
   interaction — a login attempt, an API call, a shell command over the fake
   ADB protocol, a DNS query, a raw TCP connection — is normalized into an
   `Event` record and published to Redis Streams.
2. **Redis Streams (ingest layer)** acts as the durable buffer between decoys
   and storage. Each decoy publishes to a stream (`events.raw`); an ingest
   consumer group (`ingest-cg`) reads with `XREADGROUP` so that multiple
   ingest consumer processes can share load and acknowledge (`XACK`)
   processed entries without losing events on restart.
3. **Async ingest consumer** is a Python asyncio process that reads batches
   from the stream, validates them against the `Event` schema, and writes
   them into PostgreSQL across the `sessions` and `events` tables (creating
   or updating the owning session row as needed).
4. **Analysis workers** run independently of ingestion, polling or
   subscribing to new rows in Postgres. They include:
   - a **rule engine** that flags known suspicious patterns (brute force,
     known payload signatures, command sequences),
   - a **behaviour / novelty scoring** component that compares a session's
     feature vector against historical sessions to flag cross-session
     patterns and previously-unseen behaviour,
   - a **risk scoring** component that combines rule hits and
     behaviour/novelty signals into a single risk score per session.
   Workers write their output back into Postgres (`classifications`,
   `risk_scores`, `campaigns`).
5. **FastAPI read API** exposes read-only endpoints over the Postgres tables
   for sessions, events, risk, classification, campaigns, and aggregate
   PS03 metrics (see `server/openapi.yaml` for the full contract).
6. **React/TypeScript dashboard** consumes the API to visualise sessions,
   campaigns, risk distributions, and the PS03 measurement set.

## Data model (planned)

All tables live in PostgreSQL. Columns marked "planned" are the current
design target for Phase 1; nothing is implemented yet.

### `events`

Base unit of capture, one row per attacker interaction. Modeled directly on
the Event spec:

| Column               | Type        | Notes                                             |
|-----------------------|-------------|----------------------------------------------------|
| `event_id`            | UUID (PK)   | Unique event identifier                             |
| `ts_ns`                | BIGINT      | Event timestamp, nanoseconds since epoch            |
| `session_id`           | UUID (FK)   | References `sessions.session_id`                    |
| `source`               | TEXT        | Source IP / identity of the interacting party       |
| `service`              | TEXT        | Which decoy service emitted the event (portal, api, adb, dns, tcp) |
| `action`               | TEXT        | Normalized action (e.g. `login_attempt`, `http_get`, `shell_exec`, `dns_query`) |
| `target`               | TEXT        | Target resource/path/host the action was directed at |
| `payload_hash`         | TEXT        | Hash of the raw payload (dedup / correlation)        |
| `payload_preview`      | TEXT        | Truncated/sanitized preview of the raw payload       |
| `features`             | JSONB       | Extracted feature vector for this event              |
| `labels`               | JSONB       | Any labels attached by the rule engine                |
| `ingest_latency_ms`    | INTEGER     | Time from capture to Postgres write, for the latency metric |

### `sessions`

Groups events from the same attacker interaction window.

| Column            | Type      | Notes                                       |
|--------------------|-----------|----------------------------------------------|
| `session_id`        | UUID (PK) | Unique session identifier                     |
| `source`            | TEXT      | Source IP / identity                          |
| `first_seen_ts_ns`  | BIGINT    | Timestamp of first event in session           |
| `last_seen_ts_ns`   | BIGINT    | Timestamp of most recent event in session     |
| `service_set`       | JSONB     | Set of decoy services touched during session  |
| `event_count`       | INTEGER   | Number of events in this session              |
| `status`            | TEXT      | `open` / `closed` (idle-timeout closed)       |

### `classifications`

Attack-type classification per session, produced by the rule engine /
behaviour workers.

| Column              | Type      | Notes                                         |
|----------------------|-----------|-------------------------------------------------|
| `classification_id`  | UUID (PK) | Unique identifier                                |
| `session_id`          | UUID (FK) | References `sessions.session_id`                 |
| `attack_type`         | TEXT      | e.g. `brute_force`, `recon`, `exploitation`, `unknown` |
| `confidence`          | FLOAT     | 0.0–1.0 confidence of the classification         |
| `rule_hits`           | JSONB     | Which rules fired and why                        |
| `model_version`       | TEXT      | Version/identifier of the classifier that produced this row |
| `created_ts_ns`       | BIGINT    | When the classification was produced             |

### `risk_scores`

Per-session risk score, combining rule hits and behaviour/novelty signals.

| Column            | Type      | Notes                                           |
|--------------------|-----------|---------------------------------------------------|
| `risk_score_id`     | UUID (PK) | Unique identifier                                   |
| `session_id`         | UUID (FK) | References `sessions.session_id`                    |
| `score`              | FLOAT     | 0.0–100.0 normalized risk score                     |
| `severity`           | TEXT      | `low` / `medium` / `high` / `critical`              |
| `contributing_factors` | JSONB  | Breakdown of which signals contributed to the score |
| `created_ts_ns`      | BIGINT    | When the score was computed                         |

### `campaigns`

Cross-session clustering of related activity (same actor/infra/pattern
across multiple sessions).

| Column            | Type      | Notes                                             |
|--------------------|-----------|------------------------------------------------------|
| `campaign_id`       | UUID (PK) | Unique identifier                                      |
| `name`              | TEXT      | Human-readable/auto-generated campaign name            |
| `session_ids`       | JSONB     | List of `session_id`s belonging to this campaign       |
| `first_seen_ts_ns`  | BIGINT    | Earliest session start time in the campaign            |
| `last_seen_ts_ns`   | BIGINT    | Latest session activity time in the campaign           |
| `pattern_summary`   | JSONB     | Summary of the shared pattern (TTPs, infra, payloads)  |
| `novelty_flag`      | BOOLEAN   | Whether this campaign was flagged as a novel pattern   |
