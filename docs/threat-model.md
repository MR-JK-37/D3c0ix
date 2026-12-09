# D3c0ix Threat Model

| Asset / Boundary | Threat | Mitigation Implemented |
|---|---|---|
| Public Decoy Edge (Zone B) | Attacker pivots from decoy to DB/Redis/Docker | Decoy services run on `decoy_isolated` (`internal: true`), emit only `Event`s to Redis Streams, have no DB credentials or Docker socket, and `decoy/adb/server.py` never spawns shells |
| Isolated URL Browser (Zone D) | SSRF to `127.0.0.1`, `169.254.169.254`, private LAN, DNS rebinding | `decoy/phishing_browser/ssrf.py` validates scheme, metadata hostnames, and every DNS-resolved IP on initial navigation and every `context.route` redirect (`MAX_REDIRECTS=5`); explicit `offline` vs `controlled` egress policy |
| Static APK Analyzer (Zone D) | ZIP bomb, path traversal, malformed AXML/DEX crash | `analysis/static/apk_analyzer.py` enforces 50 MB APK limit, 5000 entry limit, 150 MB uncompressed limit, rejects `..`/leading `/`, and records `parser_errors` without crashing |
| Signed Command Channel (Zone C -> A) | Unauthenticated command signing, nonce replay, system package bricking | `POST /commands/sign` requires HS256 JWT (`require_auth`); `UsedNonceRow` persists nonces in Postgres; `ALLOWED_ACTIONS` & `PROTECTED_PACKAGE_PREFIXES` enforced server- and device-side |
| User Privacy & Consent (Zone A) | Silent APK exfiltration or credential leakage | Per-file `AlertDialog` shows filename, size, SHA-256, destination, scope, and retention before any upload; `POST /apks/upload` rejects `consent_granted=false` with HTTP 403; `redact_payload()` masks tokens |

