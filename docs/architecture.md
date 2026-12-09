# D3c0ix Architecture

This document describes the current D3c0ix platform architecture across its
four security zones. See `docs/repository-audit.md` and `docs/PROGRESS.md` for
verified implementation status per component.

## Security Zones

1. **Zone A — Android Endpoint (`android/`)**
   - Offline-capable local triage (`AxmlParser`, `DexStringParser`, `OnDeviceTriageEngine`)
   - Explicit per-file consent before APK upload
   - Persistent Room scan history & WorkManager background retries
   - Configurable backend profiles (Emulator, USB `adb reverse`, LAN, Production HTTPS)

2. **Zone B — Public Deception Edge (`decoy/`)**
   - `portal` (login + fake REST API + honeytokens)
   - `adb` (passive ADB-over-TCP protocol decoy — never executes host commands)
   - `dns` (passive local DNS sinkhole — never forwards queries)
   - `tcp_catchall` (passive protocol fingerprinter)
   - `c2` (profile-driven benign elicitation state machine)
   - Connected only to Redis Streams (`decoy_isolated` internal network); no DB or Docker socket access.

3. **Zone C — Control Plane (`server/`, `analysis/`, `dashboard/`)**
   - FastAPI API (`server/api/`), authentication, device registration, signed command authority (`server/auth/`)
   - Redis Streams ingest consumer (`server/ingest/`)
   - PostgreSQL (`events`, `sessions`, `classifications`, `risk_scores`, `campaigns`, plus durable `samples` & `analysis_jobs`)
   - Background analysis worker (`server/worker.py`)
   - React + TypeScript dashboard (`dashboard/`)

4. **Zone D — Isolated Analysis Workers (`decoy/phishing_browser/`, `decoy/honey_phone/`, `analysis/static/`)**
   - **Static APK Analyzer**: bounded ZIP/AXML/DEX parser with ZIP-bomb & path-traversal guards
   - **Isolated URL Browser**: separate context with SSRF/private-IP/metadata blocking and explicit `offline` vs `controlled` egress policies
   - **Dynamic Android Sandbox (`honey_phone`)**: disposable Redroid container (`network_mode="none"`, CPU/RAM/time limits) with honest availability reporting when Redroid/Frida is absent.
