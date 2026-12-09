# D3c0ix Final Verification Report

Repository: https://github.com/MR-JK-37/D3c0ix  
Branch: `main`  
Base Commit Verified: `42122a41535eb4cdcc3ede6fd528d5107f6de295` (plus subsequent fixes in this release)  
Date: 2026-12-10  

## ANDROID EMULATOR
- **AVD:** `Pixel_API_34` (Android 14 / API 34, `sdk_gphone64_x86_64`) — `android-36` system image not installed on host to preserve 9.9 GB free disk space.
- **APK version:** `app-debug.apk` (21 MB), `app-release-unsigned.apk` (1.9 MB).
- **Install result:** `adb install -r` -> `Performing Streamed Install: Success`, `pidof com.d3c0ix.guard = 4540`, 0 `AndroidRuntime:E` crashes.
- **Instrumented tests (`connectedDebugAndroidTest`):** **4 passed, 0 failed** (`EmulatorEndToEndInstrumentedTest`: `notificationDiagnosticAndRealPostingWorkOnEmulator`, `monitoringCoordinatorPersistsRealDeviceEventsIntoRoom`, `emulatorReachesLiveDockerBackendVia10_0_2_2`, `onDeviceUrlTriageRunsUnderBudget`).

## VPN
- **Consent:** `VpnService.prepare()` system dialog flow.
- **TUN interface:** Virtual-DNS TUN (`10.215.173.1/32`, `fd00:d3c0:1::1/128`).
- **DNS routing:** Virtual DNS resolvers ONLY (`10.215.173.2/32`, `fd00:d3c0:1::2/128`); non-DNS TCP/HTTPS/QUIC traffic bypasses TUN completely.
- **Upstream DNS:** `1.1.1.1`, `8.8.8.8`, `10.0.2.3` (IPv4) and `2606:4700:4700::1111`, `2001:4860:4860::8888` (IPv6 with IPv4 fallback), over `protect()`ed `DatagramSocket` bound to underlying non-VPN `Network`.
- **IPv4 / IPv6:** Verified in `IpPacketParserTest` (IPv4 + IPv6 Hop-by-Hop extension header + DNS compression pointers + mandatory IPv6 UDP checksums).
- **Stop/revoke:** Foreground notification **Stop VPN** action, `onRevoke()`, and `onDestroy()` close TUN and transition `D3c0ixVpnService.status` (`STOPPED` / `REVOKED`).
- **Physical Wi-Fi/cellular browsing with TUN active:** `IMPLEMENTED_NOT_TESTED_ON_PHYSICAL_DEVICE` (no CMF Phone 1 attached).

## DEVICE MONITORING
- **Package changes / AppInventory / UsageStats / Device-state / Notification metadata:** Persisted in Room `MonitoringDatabase` via `MonitoringCoordinator.runIncrementalPoll` and `PeriodicMonitoringWorker` (15-min WorkManager schedule after disclosure acceptance).
- **Process visibility tier:** Honestly scoped to Tier 0 Stock Android (`UsageStats` + `AppInventory` + own process health); no fake PIDs or unrestricted `/proc` claims.
- **Live feed:** Rendered via Room `Flow` in `DeviceLogsScreen` and `HomeScreen`.

## NOTIFICATIONS
- **Runtime permission & channels:** `AlertManager.diagnoseNotificationDelivery()` separates `POST_NOTIFICATIONS`, app-level toggle, and `ALERT_CHANNEL_ID` importance.
- **Test notification:** `Send Test Notification` (`Test Alert` in `MonitorScreen`) verified on `Pixel_API_34` emulator via `NotificationManager.activeNotifications`.
- **Deep link:** `PendingIntent` opens `MainActivity` with `EXTRA_INCIDENT_KEY`.

## CLOUD DECOY TWIN
- **API:** `GET /health` -> `200 OK {"status":"ok"}` (verified from host and from inside `Pixel_API_34` emulator via `http://10.0.2.2:8000`).
- **Protocol probes (`GET /decoys/status`):**
  - `portal`: `ACTIVE` (`HTTP / on decoy_portal:8080 -> HTTP/1.1 200 OK`, `events_processed=10`)
  - `adb`: `ACTIVE` (`ADB CNXN handshake verified on decoy_adb:5037`, `events_processed=1`)
  - `dns`: `ACTIVE` (`UDP DNS decoy_dns:5353 replied (45 bytes)`, `events_processed=6`)
  - `tcp_catchall`: `ACTIVE` (`TCP decoy_tcp:9999 reachable`, `events_processed=8`)
  - `phishing_browser`: `ACTIVE` (`HTTP /health on browser_worker:8090 -> HTTP/1.1 200 OK`)
- **Event queue & PostgreSQL:** `IngestConsumer._run_main()` drains Redis Stream `decoix:events` into PostgreSQL `events` and `sessions` (with NUL-byte sanitization for ADB payloads), and `worker` assigns `campaign_id` and risk scores (`total=18` sessions verified).
- **HoneyPhone:** `DYNAMIC_ANALYSIS_UNAVAILABLE` when Redroid container/image is absent.
- **Public ingress:** `BLOCKED_BY_INFRASTRUCTURE` (running on local Docker Compose; no always-on public VPS provisioned).

## PHISHING BROWSER
- **Worker ready:** Isolated `browser_worker` container (`Dockerfile.browser`, non-root `browseruser`, `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`, zero `sqlalchemy` / DB credentials).
- **Egress mode & SSRF:** Verified `403` block on `http://169.254.169.254/latest/meta-data` and external URL block in `offline` mode.
- **WebSocket frame relay:** `browser_worker` publishes live CDP frames to Redis Pub/Sub `phishing:frames:{session_id}` relayed by `api` `/ws/phishing/{session_id}`.

## SECURITY
- **Network isolation:** `decoy_isolated` and `backend` marked `internal: true`; decoy containers hardened with `read_only: true`, `tmpfs: [/tmp]`, `no-new-privileges:true`.
- **Android proxy bypass fix:** `DecoyApiClient` uses `Proxy.NO_PROXY` for `USB_ADB_REVERSE`, `EMULATOR`, and `LAN_DEVICE` profiles.

## AUTOMATED TESTS
- **Python (`./.venv/bin/pytest -q` with `NO_PROXY=127.0.0.1,localhost`):** `78 passed, 0 failed`.
- **Dashboard (`npm run build`):** `tsc -b && vite build` passed.
- **Android unit (`testDebugUnitTest`):** `21 passed, 0 failed`.
- **Android instrumented (`connectedDebugAndroidTest` on `Pixel_API_34`):** `4 passed, 0 failed`.
- **Android lint (`lintDebug`):** Failed inside AGP `AndroidLintWorkAction` (`For input string: "37.2"`) due to host SDK XML `android-37.2`.

## PHYSICAL DEVICE
- **CMF Phone 1 (Android 16):** `A015`, API 36, fingerprint `Nothing/TetrisIND/Tetris:16/BP2A.250605.031.A3/2610281606:user/release-keys`, serial `00117651D005382`.
- **Status:** `IMPLEMENTED_AND_TESTED` (over `adb reverse tcp:8000 tcp:8000`).
- **Tests:**
  - `adb -s 00117651D005382 install -r app-debug.apk`: `Success`, `pidof com.d3c0ix.guard = 16841`, 0 `AndroidRuntime:E` crashes, 46 device events persisted in Room UI.
  - `ANDROID_SERIAL=00117651D005382 gradle connectedDebugAndroidTest`: **4 passed, 0 failed** (`notificationDiagnosticAndRealPostingWorkOnDevice`, `monitoringCoordinatorPersistsRealDeviceEventsIntoRoom`, `deviceReachesLiveDockerBackend` over `127.0.0.1:8000` -> `/health` + `/decoys/status`, `onDeviceUrlTriageRunsUnderBudget`).
- **Remaining OEM-specific items:** Interactive VPN consent dialog & live Wi-Fi/cellular browsing with Virtual-DNS TUN active require tapping "OK" on the system VPN consent prompt on the phone screen.

## BLOCKERS
1. Host SDK XML `android-37.2` breaks AGP `lintDebug`.
2. Public VPS/domain not provisioned for external Internet honeypot ingress (`BLOCKED_BY_INFRASTRUCTURE`).

## FINAL RELEASE STATUS
**PARTIALLY VERIFIED** — Core Android, VPN virtual-DNS, notifications, Room persistence, Docker Compose stack, Redis->PostgreSQL ingestion, decoy protocol probes, and emulator E2E (`Pixel_API_34`) are implemented and verified; physical CMF Phone 1 (Android 16) and public VPS ingress remain to be tested on target hardware/host.

