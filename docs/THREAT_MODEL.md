# PAVE Threat Model (STRIDE & Zone Boundaries)

## 1. Trust Boundaries
- **TB-1 (Internet -> Zone B Deception Edge)**: Untrusted attacker traffic enters decoy web/API/Cowrie/OpenCanary services. No direct route to Zone D control plane DB or Zone A endpoints.
- **TB-2 (Zone B -> Zone D Event Collector)**: One-way telemetry ingestion over authenticated API/queue. Payloads are hashed and stored as encrypted blobs; never executed in Zone D.
- **TB-3 (Zone A Endpoint UI <-> Privileged Helper)**: Unix domain socket (`0660`, root:pave) with JSON-schema allowlisted actions (`quarantine_file`, `restore_file`, `block_destination`, `unblock_destination`, `contain_process`, `health_check`). Arbitrary shell commands are rejected.
- **TB-4 (Zone A -> Zone D Evidence Upload)**: Consent-gated HTTPS/TLS upload with SHA-256 verification and device token authentication.
- **TB-5 (Zone D -> Zone C Malware Lab)**: Isolated worker queue. Disposable KVM/QEMU/Android-emulator/container workers with default-deny egress, no Docker socket, no host mounts, and automatic snapshot reset.

## 2. Key Mitigations
- **Spoofing**: Device registration tokens + RBAC JWTs for dashboard/API; Polkit (`org.pave.agent.policy`) for Linux privileged daemon install.
- **Tampering**: Chain-of-custody SHA-256 manifest on every quarantined file and uploaded evidence artifact; append-only audit log.
- **Information Disclosure**: Plaintext passwords and auth tokens in decoy interactions are HMAC-redacted before storage; evidence artifacts encrypted at rest.
- **Denial of Service**: Bounded offline event queues (`deque(maxlen=N)`), per-service resource limits, rate limiting, and zip-bomb/decompression ratio limits (`MAX_RATIO=20`, `MAX_UNCOMPRESSED=100MB`) in malware intake.
- **Elevation of Privilege**: Desktop UI never runs as root; decoy services run unprivileged; malware never executes in Control Plane or Honeypot control process.

