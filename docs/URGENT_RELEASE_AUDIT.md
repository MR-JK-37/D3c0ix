# D3c0ix Urgent Release Audit

- **Commit audited**: `984cce8129a916c321a3df7bb5fb395e5f8314a7` (`main`)
- **Primary physical target**: CMF Phone 1 (Android 16) — **NOT ATTACHED** (`adb devices -l` empty on this host)

## Reproduced Defects

1. **P0.1 — Empty persisted `backend_url`**: `GuardViewModel.kt` reads `prefs.getString("backend_url", initialProfile.defaultUrl)` without resetting empty/invalid persisted values when `initialProfile.defaultUrl` is valid.
2. **P0.2 — HTML-as-JSON crash (`Value <!DOCTYPE ... cannot be converted to JSONObject`)**: `DecoyApiClient.kt` does not validate `Content-Type` (`application/json`) or catch `JSONException` / schema errors, and does not classify typed errors (`UNEXPECTED_CONTENT_TYPE`, `INVALID_JSON_RESPONSE`, `INVALID_API_RESPONSE_SCHEMA`, `BROWSER_WORKER_UNAVAILABLE`, `SSRF_POLICY_BLOCKED`).
3. **P0.3 — Browser worker & Compose gaps**: `docker-compose.yml` lacks `browser_worker`; `decoy/phishing_browser/service.py` includes `--no-sandbox` and needs sandboxed non-root / Chromium runtime support in `Dockerfile.backend`; `PHISHING_WORKER_URL` needs `/browser-worker/health` verification.
4. **P0.4 — Cloud Decoy Twin visibility**: No `/decoys/status` backend endpoint, no Android `Cloud Decoy Twin` screen, and no Dashboard `Honeypot Operations` view.
5. **P1 — Onboarding & Feed separation**: `SENSORS` tab is a flat button list without lifecycle `ON_RESUME` auto-revalidation; `FEED` only shows manual `ScanHistoryEntity`, separating `Device Live Logs` from `Scan History`.
6. **P2 — Threat-intel provenance & continuous monitoring**: `LocalDetectionEngine.kt` uses a bare string set without source/expiry/provenance metadata; no `WorkManager` outbox exists to sync `PENDING_SYNC` events to `POST /v1/devices/{device_id}/events/batch`.
7. **CI — Missing Postgres/Redis service containers**: `.github/workflows/ci.yml` runs `pytest` without `postgres:16` and `valkey/valkey:8` service containers.

