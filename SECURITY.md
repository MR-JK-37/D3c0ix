# Security Policy & Boundary Architecture — PAVE MR!JK! Adaptive Cyber Defense

## Security Zones
PAVE strictly separates execution and data across four zones:
1. **Zone A — User Endpoint**: Lightweight Linux agent (`endpoint/linux-agent/`) and Android companion (`apps/android/`). UI runs unprivileged; privileged enforcement uses a narrow, allowlisted Polkit/systemd helper (`privileged/`). Never executes arbitrary root shells over IPC.
2. **Zone B — Cloud Deception Environment**: Isolated decoy services (`honeypot/`) and external adapters (Cowrie, OpenCanary, Dionaea). Decoy services never connect to production databases, control plane credentials, or user devices.
3. **Zone C — Cloud Malware Analysis Laboratory**: Disposable analysis plane (`malware-lab/`). Untrusted samples are encrypted at rest, verified by SHA-256, checked for zip bombs and path traversal, and never executed inside the control plane or honeypot workers.
4. **Zone D — Control Plane**: FastAPI backend (`backend/`) for authentication, RBAC, telemetry ingestion, incident orchestration, and dashboard APIs. Never executes uploaded malware.

## Credential & Secret Handling
- Decoy login portals and APIs **never** log plaintext passwords or sensitive tokens; secrets are redacted or hashed (HMAC-SHA256 with per-deployment salt) before persistence.
- Evidence files are encrypted at rest using AES-GCM / Fernet key management (`shared/cryptography/`).

## Incident Recovery
- Quarantined files on Linux endpoints are moved with `0000` permissions and metadata manifests, allowing verified restoration or permanent secure deletion.
- Network containment rules (`nftables` table `inet pave_containment`) are scoped to specific verified malicious destinations or UIDs/cgroups and can be flushed cleanly via the allowlisted `flush_containment` IPC action.

