# Open-Source Licences & Attribution

## PAVE Platform
- **License**: Apache-2.0

## Core Dependencies
| Component | License | Role |
|---|---|---|
| FastAPI / Starlette / Pydantic | MIT | Control plane API & validation |
| SQLAlchemy / aiosqlite | MIT | Relational metadata persistence |
| scikit-learn / NumPy | BSD-3-Clause | Anomaly detection & behavioural metrics |
| cryptography | Apache-2.0 / BSD-3-Clause | Evidence encryption & HMAC redaction |
| psutil | BSD-3-Clause | Endpoint telemetry & resource benchmarking |
| React / TypeScript / Vite | MIT / Apache-2.0 | Enterprise web dashboard |
| Tailwind CSS | MIT | Dashboard styling |
| Kotlin / AndroidX / Jetpack Compose | Apache-2.0 | Native Android companion application |

## Optional Honeypot & Malware Lab Integrations
| Integration | License | Isolation Boundary |
|---|---|---|
| Cowrie | BSD-3-Clause | Isolated worker container; JSON/TTY ingestion only |
| OpenCanary | BSD-3-Clause | Isolated low-interaction worker; JSON alert ingestion |
| Dionaea | GPL-2.0 | Optional isolated payload collector; no payload execution |
| Androguard | Apache-2.0 | Static APK inspection in Zone C lab |
| JADX / Apktool | Apache-2.0 | Decompilation & manifest extraction in Zone C lab |
| YARA-X | BSD-3-Clause | Deterministic rule matching in endpoint & lab |
| Ghidra | Apache-2.0 | Native binary reverse engineering in Zone C lab |

