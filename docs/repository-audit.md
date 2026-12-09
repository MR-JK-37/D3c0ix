# D3c0ix Forensic Repository Audit (Checkpoint 0)

- **Commit audited**: `d0bf328` (`main`, `origin/main`)
- **Date**: 2026-12-09

## 1. Baseline Tool & Build Verification

| Check | Command | Result | Notes |
|---|---|---|---|
| Python unit/integration tests | `NO_PROXY=127.0.0.1,localhost .venv/bin/python -m pytest tests/ -q` | **77 passed** | Requires `NO_PROXY=127.0.0.1,localhost` in proxied shells |
| Python linter (`ruff`) | `.venv/bin/ruff check shared server decoy analysis ml simulators evaluation tests` | **FAILED (45 errors)** | Existing P0 files have `SIM117`, `I001`, `ISC004`, `F401` errors — CI job will fail |
| Python type checker (`mypy`) | `.venv/bin/mypy shared server decoy analysis ml evaluation` | **FAILED (26 errors in 12 files)** | Missing stubs (`docker`, `yaml`, `sklearn`) + strict typing errors in `stream.py`, `detector.py`, `harness.py` |
| Dashboard lint | `cd dashboard && npm run lint` | **PASSED (0 errors)** | `tsc --noEmit` |
| Dashboard build | `cd dashboard && npm run build` | **PASSED** | `vite build` |
| Android unit tests & release APK | `cd android && JAVA_HOME=/usr/lib/jvm/java-17-openjdk GRADLE_USER_HOME=/tmp/gradle-home gradle testDebugUnitTest assembleRelease --no-daemon` | **PASSED (`1.2M` APK)** | `lintRelease` disabled via `checkReleaseBuilds = false` due to SDK `37.2` dir |
| Docker Compose config | `docker compose config -q` | **PASSED (exit 0)** | — |

## 2. Reproduced Findings

1. **Physical Android device cannot reach backend** (`STATUS: REPRODUCED`)
   - `android/app/src/main/java/com/d3c0ix/guard/ui/GuardViewModel.kt` defaults `backendUrl = "http://10.0.2.2:8000"`.
   - `docker-compose.yml` binds `api` to `127.0.0.1:8000:8000`.
2. **APK hash lookup is broken** (`STATUS: REPRODUCED`)
   - `server/api/p1_routes.py::lookup_hash()` queries `EventRow.payload_hash == normalized`, whereas `upload_apk()` sets `raw_payload=f"sha256={sha256} size={len(content)}"`, so `payload_hash` is the SHA-256 of the metadata string, not the APK bytes. No `SampleRow` table exists.
3. **APK upload lacks durable job workflow** (`STATUS: REPRODUCED`)
   - `POST /apks/upload` writes to `/tmp/decoix-quarantine` and immediately returns `status="queued_for_analysis"` with no `AnalysisJobRow` in PostgreSQL and no worker execution.
4. **HoneyPhone does not perform real dynamic analysis** (`STATUS: REPRODUCED`)
   - `decoy/honey_phone/manager.py::run_sample()` starts Redroid (if pulled), touches 2 fake files, and emits a synthetic `frida_script_staged` event without installing/launching the APK or attaching `frida-server`.
5. **Browser isolation is insufficient** (`STATUS: REPRODUCED`)
   - `decoy/phishing_browser/service.py` runs Playwright Chromium inside the `api` process with `--no-sandbox`, `ignore_https_errors=True`, and no SSRF / private-IP / loopback / metadata / DNS-rebinding / redirect-chain checks.
6. **Android history is in-memory only** (`STATUS: REPRODUCED`)
   - `GuardViewModel.kt` holds `feed` in `MutableStateFlow<GuardUiState>`; no Room DB or WorkManager exists.
7. **Consent flow is weak** (`STATUS: REPRODUCED`)
   - `MainActivity.kt` has a single button calling `uploadPendingApkWithConsent()` which hardcodes `consentGranted = true` without a pre-upload consent modal showing filename, size, SHA-256, destination, analysis scope, and retention.
8. **Guided uninstall does not validate package identity** (`STATUS: REPRODUCED`)
   - `MainActivity.kt` passes `selectedResult?.targetLabel` directly to `ACTION_DELETE` without `PackageManager` verification or `PrivilegeManager.isTargetPackageAllowed()`.
9. **Release signing & cleartext traffic** (`STATUS: REPRODUCED`)
   - `android/app/build.gradle.kts` signs `release` with `signingConfigs.getByName("debug")` and disables `checkReleaseBuilds` lint. `AndroidManifest.xml` sets `android:usesCleartextTraffic="true"`.
10. **Unauthenticated command signing & in-memory nonce replay** (`STATUS: REPRODUCED`)
    - `server/api/p3_routes.py` `POST /commands/sign` has no authentication or device authorization. `SignedCommandAuthority._seen_nonces` is an in-memory `set`.
11. **Stale documentation & FPR metric bug** (`STATUS: REPRODUCED`)
    - `.env.example` contains legacy `PAVE_*` variables; `docs/architecture.md` says `(Planned — Phase 0)`.
    - `evaluation/metrics.py` has a `BENIGN_CATEGORY` constant that is never checked (`if predicted is not None:`), and `analysis/classification/classifier.py` never emits `"benign"`, leaving FPR at 100%.

## 3. Prioritised Repair Plan (Checkpoints 1–8)

1. **Checkpoint 1**: Fix `ruff` + `mypy` errors, `.env.example`, APK `SampleRow` + hash lookup, `benign` classification + FPR metric, `docs/architecture.md`, and CI (`ruff`, `mypy`, `pytest`).
2. **Checkpoint 2**: Complete Android Guard (backend profiles: emulator/USB/LAN/HTTPS, Connection Diagnostics screen, Room persistence, WorkManager upload, explicit per-file consent modal, validated guided uninstall, Network Security Config & release signing config).
3. **Checkpoint 3**: Durable `SampleRow` + `AnalysisJobRow` + persistent quarantine storage + async static analysis worker + real status transitions.
4. **Checkpoint 4**: Isolated URL browser worker + SSRF/private-IP/metadata/DNS-rebinding/redirect-chain blocking + offline vs controlled-inspection modes.
5. **Checkpoint 5**: Real HoneyPhone dynamic analysis pipeline (install, launch, logcat, Frida attach when available, timeout, teardown, honest `dynamic_analysis_unavailable` status).
6. **Checkpoint 6**: Control plane auth (JWT user/device auth, protected `/commands/sign`, persistent DB nonce replay table, audit log table).
7. **Checkpoint 7–8**: `docker-compose.dev.yml` + `docker-compose.prod.yml` (Caddy TLS), `docs/cloud-provider-comparison.md`, `docs/deployment-runbook.md`, `docs/threat-model.md`, `docs/privilege-matrix.md`, full verification & PS03 report.

