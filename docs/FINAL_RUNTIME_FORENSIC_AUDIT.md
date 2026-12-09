# D3c0ix — Final Runtime Forensic Audit

**Audit Date:** 2026-12-10  
**Commit Baseline:** `42122a41535eb4cdcc3ede6fd528d5107f6de295` (`main`)  
**Host Environment:** Garuda Linux, 9.9 GB free disk, Docker available, Android SDK at `/opt/android-sdk` (`Pixel_API_34` installed; `android-36` system image omitted to preserve limited 9.9 GB disk space).

## 1. Status Matrix (Separated by Verification Level)

| Component | Implemented in Source | Tested Automatically | Verified in Docker | Verified in Emulator | Physical CMF Phone 1 |
|---|---|---|---|---|---|
| VPN DNS Monitor (`D3c0ixVpnService`) | Yes (being upgraded to Virtual DNS) | Yes (`IpPacketParserTest`) | N/A | Pending P4 | Pending device |
| Endpoint Telemetry (`MonitoringCoordinator`) | Yes (needs continuous scheduler) | Partial | N/A | Pending P4 | Pending device |
| Notifications (`AlertManager`) | Yes (needs UI Test button + E2E) | Partial | N/A | Pending P4 | Pending device |
| FastAPI Backend & Ingestion | Yes | Yes (`78 passed`) | Pending P2 | Pending P4 | Pending device |
| Cloud Decoy Twin (`portal/adb/dns/tcp`) | Yes | Yes | Pending P2 | Pending P4 | Pending device |
| Phishing Browser Worker | Yes (needs live Redis/WS frame relay) | Yes | Pending P3 | Pending P4 | Pending device |
| HoneyPhone (`decoy/honey_phone`) | Partial (Redroid optional) | Yes (unit) | `DYNAMIC_ANALYSIS_UNAVAILABLE` if no Redroid | N/A | N/A |

## 2. Reproduced User Observations & Root Causes

### Observation A — Cloud Decoy Twin (`0/0 services reachable` / `Honeypot Status Unavailable`)
- **Root Cause**: When the backend API is unreachable or not running, `GuardUiState.decoyServices` remained empty, so `DecoyTwinScreen` rendered `0/0 services reachable`. Additionally, `docker-compose.yml` bound decoy ports to `127.0.0.1` and dual-homed decoy containers onto `edge` alongside `decoy_isolated`.
- **Repair**: Start and verify full Docker stack (`postgres`, `valkey`, `migrate`, `ingest`, `worker`, `browser_worker`, `api`, `dashboard`, `decoy_portal`, `decoy_adb`, `decoy_dns`, `decoy_tcp`), upgrade `/decoys/status` with protocol-specific probes (HTTP, ADB `CNXN`, UDP DNS query, TCP connect, browser `/health`), and show `STATUS_UNKNOWN — API_UNREACHABLE` in `DecoyTwinScreen` when the API cannot be reached.

### Observation B — VPN (`DNS-only TUN active / DEGRADED / No DNS or VPN flow events captured`)
- **Root Cause**: `D3c0ixVpnService` routed the real public DNS resolver IP (`1.1.1.1/32` and `2606:4700:4700::1111/128`) directly into the TUN while skipping non-UDP/53 packets, and did not bind the upstream `DatagramSocket` to the active underlying non-VPN `Network`. On emulator/device environments where `1.1.1.1` was unreachable or timed out, 3 consecutive failures flipped the VPN to `DEGRADED`.
- **Repair**: Switch to **Virtual DNS Mode** (`10.215.173.2/32` IPv4, `fd00:d3c0:1::2/128` IPv6) so ONLY virtual DNS queries enter TUN while real `1.1.1.1` / `8.8.8.8` / TCP / HTTPS / QUIC traffic stays completely outside TUN; bind protected `DatagramSocket` to the underlying `Network` (`underlyingNetwork.bindSocket(sock)`) with configurable upstream DNS fallback (`1.1.1.1`, `8.8.8.8`, `10.0.2.3` on emulator!).

### Observation C & D — Device Live Logs (`0 shown`) & Background Monitoring
- **Root Cause**: `MonitoringCoordinator.runIncrementalPoll()` was only invoked manually (`runSensorPollNow`), with no periodic background `WorkManager` worker or `AppInventorySensor` baseline initialization on first launch.
- **Repair**: Add `PeriodicMonitoringWorker` (bounded `WorkManager` periodic work every 15 min when disclosure is accepted) + automatic initial baseline poll when disclosure is accepted + developer-marked `SELF_TEST` diagnostic emitter.

### Observation E — External Phishing Link in Ordinary Browser
- **Root Cause**: Stock Android isolates third-party browser URL bars/DOM from other apps; a DNS-only VPN sees only domain queries (if unencrypted DNS is used), never HTTPS URLs or page DOM.
- **Repair**: Document this honestly in UI and provide `Send Test Notification` + Share Target (`ACTION_SEND`) + Link Handler (`ACTION_VIEW`) + isolated Cloud Decoy Browser with real-time CDP frame streaming over Redis pub/sub -> WebSocket.

