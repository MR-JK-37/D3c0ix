# Planned Dependencies (Phase 0)

These are the dependencies planned for the P0/P1 Python backend. None of
this code exists yet — this is a forward-looking dependency plan, not an
installed `requirements.txt` or `pyproject.toml`. License information was
checked against each project's own published license file to the best of
current knowledge.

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

Note: `pytest-asyncio` is Apache-2.0, not MIT — called out explicitly since
it's easy to assume it matches `pytest`'s MIT license.
