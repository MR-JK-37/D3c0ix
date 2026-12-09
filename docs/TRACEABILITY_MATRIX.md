# PAVE Requirements Traceability Matrix

| Req ID | Requirement | Module / File(s) | Status | Verification |
|---|---|---|---|---|
| PAVE-01 | Simulated digital services (Decoy login, auth, REST API, web app, SSH/Telnet, DB personalities) | `honeypot/core/`, `honeypot/service_manager/`, `honeypot/decoys/` | Planned -> Building | `tests/test_honeypot_decoys.py` |
| PAVE-02 | Interaction logging (timestamp, session, source, method, path, headers, redacted secrets, commands, payloads) | `honeypot/event_collector/`, `honeypot/sessions/`, `backend/sessions/` | Planned -> Building | `tests/test_interaction_logging.py` |
| PAVE-03 | Suspicious interaction detection (login failures, spraying, traversal, API abuse, enumeration, timing) | `intelligence/behavioural/` | Planned -> Building | `tests/test_behavioural_engine.py` |
| PAVE-04 | Attack classification (18+ categories with evidence & confidence) | `intelligence/classification/` | Planned -> Building | `tests/test_classification.py` |
| PAVE-05 | Multi-session behavioural analysis (correlation confidence, never IP-only) | `intelligence/correlation/` | Planned -> Building | `tests/test_correlation.py` |
| PAVE-06 | Previously unseen pattern detection (Isolation Forest, statistical baselines, novelty score) | `intelligence/anomaly/` | Planned -> Building | `tests/test_novelty.py` |
| PAVE-07 | Explainable session risk scoring (separate risk, severity, confidence, factor breakdown) | `intelligence/risk_scoring/` | Planned -> Building | `tests/test_risk_scoring.py` |
| PAVE-08 | Real-time visualization backed by real collected data | `apps/web/`, `backend/api/` | Planned -> Building | `npm run build` + API integration |
| INT-01 | Unified honeypot adapter contract & Cowrie/OpenCanary/Dionaea adapters | `honeypot/adapters/` | Planned -> Building | `tests/test_adapters.py` |
| END-01 | Lightweight Linux endpoint agent, Polkit first-run setup, offline queue, containment | `endpoint/linux-agent/`, `privileged/` | Planned -> Building | `tests/test_endpoint_agent.py` |
| AND-01 | Native Kotlin Android companion (APK static scan, VpnService, consent upload, notifications) | `apps/android/` | Planned -> Building | Kotlin source + build/lint check |
| LAB-01 | Cloud malware lab (intake, zip-bomb/traversal guard, static APK, dynamic sandbox, RE) | `malware-lab/` | Planned -> Building | `tests/test_malware_lab.py` |
| MET-01 | Evaluation metrics (F1, FPR, latency P50/P95/P99, RSS/CPU benchmarks) | `intelligence/evaluation/`, `scripts/benchmark.py` | Planned -> Building | `tests/test_evaluation.py` |

