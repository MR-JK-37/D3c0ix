# Dependencies

Phase 1 implemented and installed the Python backend dependencies planned
in Phase 0 (see `pyproject.toml`), plus a small number of additions
discovered while wiring up async SQLAlchemy + Alembic. License information
was checked against each project's own published license file to the best
of current knowledge.

| Package | Purpose | License | Size impact |
|---|---|---|---|
| fastapi | Read API framework serving sessions/events/risk/classification/campaigns/metrics | MIT | Small — thin ASGI framework, few transitive deps beyond Starlette/Pydantic |
| pydantic (v2) | Data validation/serialization for Event schema and API request/response models | MIT | Small-medium — compiled core (pydantic-core, Rust) adds a native wheel |
| sqlalchemy (2.x) | ORM/Core for PostgreSQL access (sessions, events, classifications, risk_scores, campaigns) | MIT | Medium |
| alembic | Database schema migrations for the Postgres tables | MIT | Small |
| redis (redis-py, async client) | Client for Redis Streams ingest layer (XADD/XREADGROUP/XACK) | MIT | Small |
| scikit-learn | Behaviour/novelty/risk scoring models (rule-based + classical ML, no deep learning in P0) | BSD-3-Clause | Medium-large — pulls numpy/scipy |
| numpy | Numerical backbone for scikit-learn and feature vector math | BSD-3-Clause | Medium |
| pyyaml | Config file parsing (decoy configs, rule definitions) | MIT | Small |
| pytest | Test runner | MIT | Small (dev only) |
| pytest-asyncio | Async test support for ingest consumer / API tests | Apache-2.0 | Small (dev only) |
| httpx | Async HTTP client for API tests and inter-service calls | BSD-3-Clause | Small |
| testcontainers | Spin up real Postgres/Redis containers for integration tests | Apache-2.0 | Small-medium (dev only, requires Docker) |
| asyncpg | Async PostgreSQL driver used by the SQLAlchemy async engine (`postgresql+asyncpg://`) | Apache-2.0 | Small-medium — native wheel |
| greenlet | Required by SQLAlchemy's asyncio extension (`sqlalchemy.ext.asyncio`) to bridge sync/async internals | MIT | Small — native wheel |
| hatchling | Build backend for `pyproject.toml` (chosen over setuptools for a simpler, PEP 621-native config) | MIT | Small (build-time only) |

Note: `pytest-asyncio` is Apache-2.0, not MIT — called out explicitly since
it's easy to assume it matches `pytest`'s MIT license. `asyncpg` is also
Apache-2.0, not BSD/MIT like most of the SQLAlchemy stack.

## Phase 4 dependency verification

No new packages were added for Phase 4 (behaviour features, clustering,
novelty detection, risk scoring) — `scikit-learn` and `numpy` were already
installed from Phase 0/1. Verified in `.venv` before writing any Phase 4
code:

- `scikit-learn` `1.9.1`, `numpy` `2.5.5` (`.venv/bin/pip show scikit-learn
  numpy`) — both well above the `sklearn.cluster.HDBSCAN` requirement of
  `scikit-learn>=1.3`; no `pyproject.toml`/venv upgrade was needed.
- `from sklearn.cluster import HDBSCAN` succeeds directly in `.venv`
  (confirmed with a one-line import check) — used as-is in
  `analysis/behaviour/clustering.py`, no substitute clusterer.
- `sklearn.ensemble.IsolationForest` (used in `analysis/novelty/detector.py`)
  and `pyyaml` (used to load `analysis/risk/config.yaml`) were already
  present from earlier phases.

Phase 1 note: `testcontainers` is installed and importable (verified via
`pip show testcontainers`), but the actual Phase 1 test run used manually
started Docker containers (`valkey/valkey:8` on 6379, `postgres:16` on
5432) instead, since they were already up and reachable before the test
run and reusing them avoided double-provisioning the same ports.

## Phase 2 additions

| Package | Purpose | License | Size impact |
|---|---|---|---|
| uvicorn | ASGI server used to run the decoy portal (`decoy/portal/app.py`'s FastAPI sub-app) both standalone (`python -m decoy.portal.app`) and embedded in tests via `uvicorn.Server.serve()` run as an asyncio task | BSD-3-Clause | Small |
| python-multipart | Required by FastAPI/Starlette to parse `application/x-www-form-urlencoded` and multipart bodies — needed because `decoy/portal/app.py`'s `POST /login` route declares `username`/`password` as `Form(...)` fields. Missing this dependency was found and fixed during Phase 2 (FastAPI raised `RuntimeError: Form data requires "python-multipart" to be installed` at route-registration time until it was added) | Apache-2.0 | Small |

Both verified via `pip show <package>` against the actual installed
wheel's `License-Expression` metadata field, confirmed against the
upstream `LICENSE` file bundled in each wheel.

## Phase 5 additions

No new packages were added for Phase 5 (simulators + evaluation
harness). `httpx` was already installed (Phase 0's dev dependency,
`pyproject.toml`'s `[project.optional-dependencies].dev`) and is used
directly by `simulators/_portal_client.py`/`simulators/scanner.py`/
`simulators/brute_forcer.py`/`simulators/phishing_kit.py`/
`simulators/benign_user.py` as the real async HTTP client driving
traffic against the decoy portal — not just for tests anymore, so it is
now also a genuine runtime dependency of `evaluation.harness`, not only
a dev/test one (`pyproject.toml` was not changed to move it, since it
remains correct either way: `evaluation.harness` is itself a dev/eval
tool, not part of the deployed decoy/analysis stack).

`evaluation/metrics.py::compute_classification_metrics()` deliberately
does NOT import `sklearn.metrics.precision_recall_fscore_support` for
its precision/recall/F1 computation, even though `scikit-learn` is
already an installed dependency (Phase 0/4) — see that module's
docstring for the reasoning (plain TP/FP/FN counting has no
averaging-mode footguns and keeps the module import-light for a few
lines of arithmetic). This is a deliberate choice documented at the use
site, not a missed opportunity.


## Phase 6 additions (Dashboard + Docker Compose)

Frontend (`dashboard/package.json`):

| Package | Purpose | License | Size impact |
|---|---|---|---|
| `react` / `react-dom` | UI rendering for the D3c0ix threat & behaviour console (`dashboard/`) | MIT | Small-medium |
| `@tanstack/react-query` | Polling/caching and async server-state management against the FastAPI Read API | MIT | Small |
| `lucide-react` | Minimal vector icons for console navigation and status indicators | ISC | Small (tree-shaken by Vite) |
| `vite` / `@vitejs/plugin-react` / `typescript` | Dev server, strict TypeScript checking (`tsc -b`), and production bundle | MIT / Apache-2.0 | Dev/build only |


## P1 additions (Phishing Browser + Android Guard)

Python (`pyproject.toml`):

| Package | Purpose | License | Size impact |
|---|---|---|---|
| `playwright` | Isolated Chromium browser automation + CDP screencast streaming in `decoy/phishing_browser/service.py` | Apache-2.0 | Medium (~54 MB wheel; uses system `/usr/bin/chromium` in local/dev runs) |

Android (`/android/app/build.gradle.kts`):

| Package | Purpose | License | Size impact |
|---|---|---|---|
| `androidx.compose.*` / `material3` | Declarative UI for Guard screens (Home, Feed, Detail, Live View, Privilege/Limits) | Apache-2.0 | Small-medium (R8 minified) |
| `androidx.activity:activity-compose` / `lifecycle-*` | Activity integration, ViewModel, `StateFlow` lifecycle collection | Apache-2.0 | Small |
| `org.jetbrains.kotlinx:kotlinx-coroutines-android` | Non-blocking IO for hash lookup, link redirect, and APK upload | Apache-2.0 | Small |
| `com.squareup.okhttp3:okhttp` | HTTP/multipart + WebSocket client for Decoy Twin API & CDP screencast frames | Apache-2.0 | Small |
| `junit:junit` | Unit tests for in-house AXML/DEX parsers and triage engine (test-only) | EPL-1.0 | None in APK |


## P2 additions (`honey_phone`, C2 emulator, static+dynamic analysis, STIX/Navigator)

Python (`pyproject.toml`):

| Package | Purpose | License | Size impact |
|---|---|---|---|
| `docker` (`docker-py`) | Python Docker SDK used by `decoy/honey_phone/manager.py` to launch, limit, seed, and tear down isolated Redroid containers | Apache-2.0 | Small |


## P3 additions (Ed25519 Signed Command Channel)

Python (`pyproject.toml`):

| Package | Purpose | License | Size impact |
|---|---|---|---|
| `cryptography` | Ed25519 key generation, signing, and verification for cloud-to-device commands (`server/auth/signed_commands.py`) | Apache-2.0 OR BSD-3-Clause | Small-medium (~4.9 MB wheel) |
