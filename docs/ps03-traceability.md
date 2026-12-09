# PS03 Traceability Matrix

Tracks each PS03 requirement item against planned implementation. Nothing in
this repository is implemented yet as of Phase 0 — see `docs/PROGRESS.md`
for the real status of work done so far. All rows below are "planned"; none
are marked done because no application code exists yet.

| PS03 Item | Description | Status | Module/File |
|---|---|---|---|
| 1. Simulated decoy service | Deceptive services (portal + fake REST API, ADB-protocol, DNS sinkhole, TCP catch-all) that mimic real targets to attract attacker interaction | **DONE (Phase 2)** | `decoy/framework/service.py::DecoyService`, `decoy/portal/app.py::PortalService`, `decoy/portal/honeytokens.py`, `decoy/adb/server.py::ADBServer`, `decoy/dns/sinkhole.py::DNSSinkhole`, `decoy/tcp_catchall/sniffer.py::TCPCatchAllSniffer` |
| 2. Interaction logs | Every attacker interaction normalized into a structured `Event` and persisted | **DONE (Phases 1-2)** | `shared/events.py::Event`/`Event.from_raw_payload()` (Phase 1), `server/ingest/stream.py::EventStream`/`server/ingest/consumer.py` (Phase 1), `decoy/framework/service.py::DecoyService.emit()` (Phase 2 — every decoy service's logged interaction is an `Event` published onto the Phase 1 Redis Streams pipeline) |
| 3. Suspicious pattern detection | Rule engine flags known-bad patterns (brute force, payload signatures, command sequences) | **DONE (Phase 3)** | `analysis/rules/dsl.py::Rule`/`RuleCondition`/`RuleThreshold`, `analysis/rules/engine.py::RuleEngine.evaluate_event()`, `analysis/rules/session_window.py`, `analysis/rules/corpus/*.yaml` (brute_force, credential_stuffing, scanning_recon, injection, abnormal_request_rate, honeytoken_interaction) |
| 4. Attack classification | Per-session attack-type classification with confidence score | **DONE (Phase 3)** | `analysis/classification/classifier.py::classify_session()`/`persist_classification()`, `analysis/classification/pipeline.py::classify_recent_sessions()`, `server/models.py::ClassificationRow` |
| 5. Cross-session behaviour analysis | Behaviour scoring that compares sessions against historical sessions for related/repeated activity | **DONE (Phase 4)** | `analysis/behaviour/features.py::session_vector()`/`SessionVector`, `analysis/behaviour/clustering.py::cluster_campaigns()`/`cluster_recent_sessions()` (HDBSCAN campaign clustering, persisted into `server/models.py::CampaignRow` + `SessionRow.campaign_id`) |
| 6. Novel pattern detection | Novelty scoring flags previously-unseen behaviour/campaigns | **DONE (Phase 4)** | `analysis/novelty/detector.py::NoveltyDetector`/`NoveltyResult`/`detect_novelty_for_recent_sessions()` (IsolationForest, self-supervised baseline, auto-calibrated threshold; `previously_unseen` flag persisted into `server/models.py::ClassificationRow.novelty`) |
| 7. Risk scoring | Combines rule hits and behaviour/novelty signals into a per-session risk score | **DONE (Phase 4)** | `analysis/risk/scoring.py::risk_score()`/`score_recent_sessions()`, `analysis/risk/config.yaml` (weights/band thresholds), persisted into `server/models.py::RiskScoreRow` |
| 8. Visualisation | Dashboard presenting sessions, campaigns, risk, and classification data | planned — see PROGRESS.md | `apps/web/src/App.tsx` (to be rebuilt) |
| Flow: Decoy → Logs → Behaviour → Risk | End-to-end pipeline wiring decoys through ingestion, analysis, and scoring | planned — see PROGRESS.md | `docs/architecture.md` (design), full pipeline across `decoy/`, `ingest/`, `analysis/` |
| Measurement: Detection rate | % of attacker sessions correctly flagged as malicious | planned — see PROGRESS.md | `analysis/evaluation/metrics.py` |
| Measurement: Precision / Recall / F1 | Standard classification quality metrics for attack classification | planned — see PROGRESS.md | `analysis/evaluation/metrics.py` |
| Measurement: False-positive rate | % of benign/background sessions incorrectly flagged | planned — see PROGRESS.md | `analysis/evaluation/metrics.py` |
| Measurement: Behavioural classification accuracy | Accuracy of attack-type classification against labeled test sessions | planned — see PROGRESS.md | `analysis/evaluation/metrics.py` |
| Measurement: Average detection latency | Time from event capture to classification/risk score availability | planned — see PROGRESS.md | `analysis/evaluation/latency.py` |
| Measurement: Event capture completeness | % of actual attacker actions captured as events (no silent drops) | planned — see PROGRESS.md | `ingest/consumer.py` (ack/dedup logic), `analysis/evaluation/completeness.py` |
| Measurement: Processing throughput | Events/sessions processed per unit time by the ingest + analysis pipeline | planned — see PROGRESS.md | `analysis/evaluation/throughput.py` |
