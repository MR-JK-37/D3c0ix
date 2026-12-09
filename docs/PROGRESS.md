# D3c0ix — Progress Log

## Done (Phase 0)

Commit `706963b` — "chore: remove legacy PAVE scaffold before D3c0ix rebuild"
removed all 78 files from the prior unrelated PAVE project scaffold.

This Phase 0 bootstrap pass (committed separately, see below) added:

- `.gitignore` — Python/Node/Docker/env/IDE/OS exclusions, plus scoped
  dataset (`data/**/*.csv`, `data/**/*.parquet`), APK, and large-binary
  exclusions (not a repo-wide csv/parquet blanket ignore).
- `LICENSE` — MIT license, copyright MR-JK-37, 2026.
- `README.md` — project description, Status section (explicitly lists
  Android client/honey_phone, C2 emulator, and ML-on-real-datasets as NOT
  YET IMPLEMENTED), and a placeholder Quickstart.
- `docs/architecture.md` — component diagram and data model
  (`events`, `sessions`, `classifications`, `risk_scores`, `campaigns`)
  for the planned decoy → Redis Streams → Postgres → analysis workers →
  FastAPI → React dashboard pipeline.
- `docs/ps03-traceability.md` — traceability table mapping all 8 PS03
  items, the Decoy→Logs→Behaviour→Risk flow, and all 7 required
  measurements to planned module paths. All rows marked
  "planned — see PROGRESS.md" since nothing is implemented yet.
- `docs/dependencies.md` — planned P0 Python dependencies with purpose,
  verified license, and size impact.
- `server/openapi.yaml` — hand-written OpenAPI 3.0 contract for
  `GET /sessions`, `/sessions/{id}`, `/sessions/{id}/events`,
  `/sessions/{id}/risk`, `/sessions/{id}/classification`, `/campaigns`,
  `/metrics/ps03`.

No application code (FastAPI app, decoy services, ingestion, analysis
workers, dashboard) exists yet — this phase was git hygiene + documentation
only, per plan.

## Next

**Phase 1: Event model + Redis Streams ingestion pipeline**

- Define the `Event` Pydantic model matching `docs/architecture.md`.
- Stand up Redis Streams (`events.raw` stream, `ingest-cg` consumer group).
- Build the async ingest consumer that reads from the stream, validates
  events, and writes `sessions`/`events` rows into PostgreSQL via
  SQLAlchemy 2.x, with Alembic migrations for the initial schema.
- Add pytest + pytest-asyncio + testcontainers-based integration tests
  exercising a real Postgres + Redis via Docker.

## Blocked

None currently.

## Verified commands

Output below was captured for real from the working tree at the time this
file was written (before the Phase 0 docs commit).

```
$ git log --oneline
706963b chore: remove legacy PAVE scaffold before D3c0ix rebuild
fa9abc1 feat: implement PAVE MR!JK! Adaptive Cyber Defense platform
20a52ab first commit
```

```
$ git status
On branch main
Your branch is ahead of 'origin/main' by 1 commit.
  (use "git push" to publish your local commits)

Changes to be committed:
  (use "git restore --staged <file>..." to unstage)
	modified:   .gitignore
	new file:   LICENSE
	new file:   README.md
	new file:   docs/architecture.md
	new file:   docs/dependencies.md
	new file:   docs/ps03-traceability.md
	new file:   server/openapi.yaml

Untracked files:
  (use "git add <file>..." to include in what will be committed)
	1796814254533_image.png
```

Note: `1796814254533_image.png` is an unrelated stray file in the repo root,
not part of this Phase 0 work; it was deliberately left untracked and is
not included in any commit made here.

```
$ git log -1 --format='%an <%ae> | %cn <%ce>'
MR-JK-37 <231611281+MR-JK-37@users.noreply.github.com> | MR-JK-37 <231611281+MR-JK-37@users.noreply.github.com>
```
