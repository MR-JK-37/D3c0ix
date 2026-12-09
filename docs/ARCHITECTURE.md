# PAVE — MR!JK! Adaptive Cyber Defense Architecture

## Four-Zone Architecture

```
+-------------------------------------------------------------------+
| ZONE A: USER ENDPOINT                                             |
| - Linux Agent (endpoint/linux-agent): sensors, YARA/rules,        |
|   offline policy cache, bounded queue, quarantine, nftables       |
| - Privileged Helper (privileged/): Polkit + systemd + Unix IPC    |
| - Android Companion (apps/android): Kotlin/Compose, VpnService,   |
|   local APK static inspector, consent-gated upload                |
+-------------------------------+-----------------------------------+
                                | TLS + Device Auth + Consent
                                v
+-------------------------------+-----------------------------------+
| ZONE D: CONTROL PLANE (backend/)                                  |
| - FastAPI Gateway, Auth & RBAC, Device & Policy Management        |
| - Event Ingestion, Incident Orchestration, Audit Logs             |
| - WebSocket/SSE Live Stream -> React + TS Dashboard (apps/web)    |
+-------+-------------------------------------------+---------------+
        | Telemetry / Replay                        | Job Queue
        v                                           v
+-------+-----------------------+   +---------------+---------------+
| ZONE B: CLOUD DECEPTION       |   | ZONE C: CLOUD MALWARE LAB     |
| - Decoy Service Manager       |   | - Isolated Intake & Hash Check|
| - Decoy Web / Login / API     |   | - Static APK & Binary Analysis|
| - Cowrie / OpenCanary /       |   | - Disposable Android Dynamic  |
|   Dionaea Adapters            |   |   Sandbox & Reverse Eng.      |
| - Behavioural & Risk Engine   |   | - Threat Intel Connectors     |
+-------------------------------+   +-------------------------------+
```

## Core Workflow: Endpoint-to-Cloud Investigation
1. **Local Detection**: Endpoint agent detects suspicious file/process/APK/network behaviour offline or online.
2. **Immediate Local Containment**: Narrowest authorised control (quarantine file, restrict process, block destination via nftables or Android VPN) independent of cloud availability.
3. **Evidence Preservation**: SHA-256, metadata, logs, and chain-of-custody manifest recorded locally.
4. **Secure Cloud Transfer**: With user/policy consent, encrypted upload to Zone D -> Zone C isolated intake; hash verified; local original preserved in quarantine.
5. **Cloud Analysis & Honeypot Correlation**: Static analysis, disposable Android/sandbox detonation, reverse engineering, and correlation with Zone B honeypot observations.
6. **Dashboard & Remediation**: Real-time timeline updates via WebSocket; evidence-backed remediation guidance and verification.

