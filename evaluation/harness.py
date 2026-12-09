"""Phase 5 PS03 evaluation harness.

Orchestrates one full, real, end-to-end run:

1. Starts all 4 decoy services (`decoy.portal.app.PortalService`,
   `decoy.adb.server.ADBServer`, `decoy.dns.sinkhole.DNSSinkhole`,
   `decoy.tcp_catchall.sniffer.TCPCatchAllSniffer`) as in-process asyncio
   tasks — simplest option here since this is a test harness, not a
   packaging concern, and every service's `start()` already returns once
   its listener is actually bound.
2. Starts a background ingest-consumer polling loop (`IngestConsumer.run_once`
   in a loop) against the REAL `decoix-valkey` Redis and
   `decoix-postgres-test` Postgres containers.
3. Runs every configured simulator (`simulators/*`) against the live
   decoys, collecting real ground truth as it goes.
4. Waits for the pipeline to drain (real event-count-landed vs
   event-count-sent measurement — this literally *is* "event capture
   completeness").
5. Runs the Phase 3/4 pipelines for real against the real DB state:
   `classify_recent_sessions`, `cluster_recent_sessions`,
   `detect_novelty_for_recent_sessions`, `score_recent_sessions`.
6. Computes all 7 PS03 measurements from real persisted rows vs real
   ground truth (`evaluation.metrics`), and returns an `EvaluationResult`
   with every number coming from this actual run — never invented.

Run directly: `python -m evaluation.harness --scenario smoke`.
"""

from __future__ import annotations

import argparse
import asyncio
import random
import statistics
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import redis.asyncio as redis_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from analysis.classification.pipeline import classify_recent_sessions
from analysis.behaviour.clustering import cluster_recent_sessions
from analysis.novelty.detector import detect_novelty_for_recent_sessions
from analysis.risk.scoring import score_recent_sessions
from decoy.adb.server import ADBServer
from decoy.dns.sinkhole import DNSSinkhole
from decoy.portal.app import PortalService
from decoy.tcp_catchall.sniffer import TCPCatchAllSniffer
from evaluation.metrics import (
    ClassificationMetrics,
    BehaviouralAccuracyResult,
    compute_behavioural_accuracy,
    compute_capture_completeness,
    compute_classification_metrics,
    compute_throughput,
    dedupe_ground_truth,
)
from evaluation.scenario import Scenario, get_scenario
from server.database import get_database_url
from server.ingest.consumer import DEFAULT_GROUP, IngestConsumer, process_event
from server.ingest.stream import EventStream
from server.models import CampaignRow, ClassificationRow, EventRow, SessionRow
from simulators.benign_user import run_benign_user_session
from simulators.brute_forcer import run_brute_forcer_session
from simulators.ground_truth import ground_truth_path_for_scenario, read_ground_truth
from simulators.phishing_kit import run_phishing_kit_session
from simulators.rat_beacon import run_rat_beacon_session
from simulators.scanner import run_scanner_session

REDIS_URL = "redis://127.0.0.1:6379/0"


@dataclass
class EvaluationResult:
    scenario_name: str
    started_at_iso: str
    finished_at_iso: str

    events_sent_total: int
    events_landed_total: int
    capture_completeness: float

    ingest_duration_seconds: float
    throughput_events_per_sec: float

    mean_real_ingest_latency_ms: float
    legacy_event_ingest_latency_ms_mean: float
    mean_classification_latency_ms: float
    mean_total_detection_latency_ms: float
    latency_sample_count: int

    classification_metrics: ClassificationMetrics
    behavioural_accuracy: BehaviouralAccuracyResult

    sessions_total: int
    sessions_classified: int
    campaigns_total: int
    attack_sessions_ground_truth: int
    benign_sessions_ground_truth: int

    simulator_run_counts: dict[str, int] = field(default_factory=dict)


async def _consumer_loop(
    consumer: IngestConsumer,
    process_event_fn,
    stop_event: asyncio.Event,
) -> None:
    while not stop_event.is_set():
        processed = await consumer.run_once(max_events=200, process_event_fn=process_event_fn)
        if processed == 0:
            await asyncio.sleep(0.05)


async def _reset_infra(database_url: str) -> None:
    engine = create_async_engine(database_url, future=True)
    async with engine.begin() as conn:
        await conn.execute(
            text("TRUNCATE TABLE events, sessions, classifications, risk_scores, campaigns RESTART IDENTITY CASCADE")
        )
    await engine.dispose()

    redis_client = redis_asyncio.from_url(REDIS_URL)
    await redis_client.delete("decoix:events", "decoix:events:deadletter")
    await redis_client.aclose()


async def _run_simulator_batch(scenario: Scenario, ground_truth_path: Path) -> dict[str, int]:
    """Run every configured simulator's sessions, bounded by
    `scenario.max_concurrency`. Returns {simulator_name: total_events_sent}."""
    rng = random.Random(scenario.seed)
    semaphore = asyncio.Semaphore(scenario.max_concurrency)
    events_sent_by_simulator: dict[str, int] = {}
    lock = asyncio.Lock()

    async def _record(name: str, count: int) -> None:
        async with lock:
            events_sent_by_simulator[name] = events_sent_by_simulator.get(name, 0) + count

    async def _scanner_task() -> None:
        async with semaphore:
            result = await run_scanner_session(
                host=scenario.portal_host,
                port=scenario.portal_port,
                scenario=scenario.name,
                ground_truth_path=ground_truth_path,
            )
            await _record("scanner", result.events_sent)

    async def _brute_forcer_task() -> None:
        async with semaphore:
            result = await run_brute_forcer_session(
                host=scenario.portal_host,
                port=scenario.portal_port,
                scenario=scenario.name,
                ground_truth_path=ground_truth_path,
            )
            await _record("brute_forcer", result.events_sent)

    async def _phishing_kit_task() -> None:
        async with semaphore:
            result = await run_phishing_kit_session(
                host=scenario.portal_host,
                port=scenario.portal_port,
                scenario=scenario.name,
                ground_truth_path=ground_truth_path,
            )
            await _record("phishing_kit", result.events_sent)

    async def _rat_beacon_task() -> None:
        async with semaphore:
            result = await run_rat_beacon_session(
                adb_host=scenario.adb_host,
                adb_port=scenario.adb_port,
                portal_host=scenario.portal_host,
                portal_port=scenario.portal_port,
                scenario=scenario.name,
                ground_truth_path=ground_truth_path,
            )
            await _record("rat_beacon", result.adb_events_sent + result.injection_events_sent)

    async def _benign_user_task(iteration_rng: random.Random) -> None:
        async with semaphore:
            result = await run_benign_user_session(
                host=scenario.portal_host,
                port=scenario.portal_port,
                scenario=scenario.name,
                ground_truth_path=ground_truth_path,
                rng=iteration_rng,
            )
            await _record("benign_user", result.events_sent)

    task_factories = {
        "scanner": _scanner_task,
        "brute_forcer": _brute_forcer_task,
        "phishing_kit": _phishing_kit_task,
        "rat_beacon": _rat_beacon_task,
    }

    coros = []
    for spec in scenario.simulators:
        if spec.name == "benign_user":
            for _ in range(spec.count):
                coros.append(_benign_user_task(random.Random(rng.randint(0, 2**31))))
            continue
        factory = task_factories.get(spec.name)
        if factory is None:
            raise ValueError(f"unknown simulator in scenario: {spec.name!r}")
        for _ in range(spec.count):
            coros.append(factory())

    await asyncio.gather(*coros)
    return events_sent_by_simulator


async def run_scenario(scenario: Scenario, *, runs_dir: Path | None = None) -> EvaluationResult:
    started_at_ns = time.time_ns()
    started_at_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started_at_ns / 1e9))

    database_url = get_database_url()
    await _reset_infra(database_url)

    run_dir = Path(runs_dir) if runs_dir is not None else Path(tempfile.mkdtemp(prefix="d3c0ix-eval-"))
    ground_truth_path = ground_truth_path_for_scenario(scenario.name, runs_dir=run_dir)

    engine = create_async_engine(database_url, future=True)
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    portal = PortalService(host=scenario.portal_host, port=scenario.portal_port, redis_url=REDIS_URL)
    adb = ADBServer(host=scenario.adb_host, port=scenario.adb_port, redis_url=REDIS_URL)
    dns = DNSSinkhole(host=scenario.dns_host, port=scenario.dns_port, redis_url=REDIS_URL)
    tcp = TCPCatchAllSniffer(host=scenario.tcp_host, port=scenario.tcp_port, redis_url=REDIS_URL)
    await asyncio.gather(portal.start(), adb.start(), dns.start(), tcp.start())

    consumer_stream = EventStream(redis_url=REDIS_URL)
    consumer = IngestConsumer(consumer_stream, session_factory, group=DEFAULT_GROUP, consumer_name="eval-harness")

    ingest_records: list[tuple[str, str, int, int]] = []

    async def tracking_process_event_fn(sess_factory, event) -> None:
        await process_event(sess_factory, event)
        ingest_records.append((event.event_id, event.session_id, event.ts_ns, time.time_ns()))

    stop_event = asyncio.Event()
    consumer_task = asyncio.create_task(_consumer_loop(consumer, tracking_process_event_fn, stop_event))

    try:
        traffic_start_ns = time.time_ns()
        events_sent_by_simulator = await _run_simulator_batch(scenario, ground_truth_path)
        events_sent_total = sum(events_sent_by_simulator.values())

        # Drain: poll real landed-event count vs real sent count, with a
        # timeout. This loop IS the "event capture completeness"
        # measurement's data collection, not a side effect of it.
        deadline = time.monotonic() + scenario.drain_timeout_seconds
        events_landed_total = 0
        async with session_factory() as db_session:
            events_landed_total = (await db_session.execute(select(func.count()).select_from(EventRow))).scalar_one()
        while events_landed_total < events_sent_total and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
            async with session_factory() as db_session:
                events_landed_total = (
                    await db_session.execute(select(func.count()).select_from(EventRow))
                ).scalar_one()
        ingest_end_ns = time.time_ns()
        ingest_duration_seconds = (ingest_end_ns - traffic_start_ns) / 1e9
    finally:
        stop_event.set()
        try:
            await asyncio.wait_for(consumer_task, timeout=5.0)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            consumer_task.cancel()
        await consumer_stream.close()
        await asyncio.gather(portal.stop(), adb.stop(), dns.stop(), tcp.stop())
        await asyncio.gather(portal.close(), adb.close(), dns.close(), tcp.close())

    # --- Phase 3/4 pipelines, for real, against the real DB state ---
    classification_start_ns = time.time_ns()
    await classify_recent_sessions(session_factory)
    classification_end_ns = time.time_ns()
    await cluster_recent_sessions(session_factory)
    await detect_novelty_for_recent_sessions(session_factory)
    await score_recent_sessions(session_factory)

    # --- Pull back real persisted state ---
    async with session_factory() as db_session:
        sessions_total = (await db_session.execute(select(func.count()).select_from(SessionRow))).scalar_one()
        campaigns_total = (await db_session.execute(select(func.count()).select_from(CampaignRow))).scalar_one()

        classification_rows = (await db_session.execute(select(ClassificationRow))).scalars().all()
        classifications_by_session = {row.session_id: row.attack_type for row in classification_rows}
        classification_created_ts_by_session = {row.session_id: row.created_ts_ns for row in classification_rows}

        session_rows = (await db_session.execute(select(SessionRow))).scalars().all()
        campaign_label_by_session = {row.session_id: row.campaign_id for row in session_rows}

        legacy_latency_values = (
            (await db_session.execute(select(EventRow.ingest_latency_ms))).scalars().all()
        )

    ground_truth_records = read_ground_truth(ground_truth_path)
    ground_truth = dedupe_ground_truth(ground_truth_records)

    classification_metrics = compute_classification_metrics(ground_truth, classifications_by_session)
    behavioural_accuracy = compute_behavioural_accuracy(ground_truth, campaign_label_by_session)

    # --- Latency ---
    mean_real_ingest_latency_ms = 0.0
    latest_ingested_ts_by_session: dict[str, int] = {}
    if ingest_records:
        per_event_latency_ms = [(rec[3] - rec[2]) / 1e6 for rec in ingest_records]
        mean_real_ingest_latency_ms = statistics.fmean(per_event_latency_ms)
        for _event_id, session_id, _ts_ns, ingested_ts_ns in ingest_records:
            prev = latest_ingested_ts_by_session.get(session_id, 0)
            latest_ingested_ts_by_session[session_id] = max(prev, ingested_ts_ns)

    legacy_event_ingest_latency_ms_mean = (
        statistics.fmean(legacy_latency_values) if legacy_latency_values else 0.0
    )

    classification_latencies_ms: list[float] = []
    for session_id, created_ts_ns in classification_created_ts_by_session.items():
        ingested_ts_ns = latest_ingested_ts_by_session.get(session_id)
        if ingested_ts_ns is None:
            continue
        classification_latencies_ms.append(max(0.0, (created_ts_ns - ingested_ts_ns) / 1e6))
    mean_classification_latency_ms = (
        statistics.fmean(classification_latencies_ms) if classification_latencies_ms else 0.0
    )

    mean_total_detection_latency_ms = mean_real_ingest_latency_ms + mean_classification_latency_ms

    finished_at_ns = time.time_ns()
    finished_at_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(finished_at_ns / 1e9))

    result = EvaluationResult(
        scenario_name=scenario.name,
        started_at_iso=started_at_iso,
        finished_at_iso=finished_at_iso,
        events_sent_total=events_sent_total,
        events_landed_total=events_landed_total,
        capture_completeness=compute_capture_completeness(events_sent_total, events_landed_total),
        ingest_duration_seconds=ingest_duration_seconds,
        throughput_events_per_sec=compute_throughput(events_landed_total, ingest_duration_seconds),
        mean_real_ingest_latency_ms=mean_real_ingest_latency_ms,
        legacy_event_ingest_latency_ms_mean=legacy_event_ingest_latency_ms_mean,
        mean_classification_latency_ms=mean_classification_latency_ms,
        mean_total_detection_latency_ms=mean_total_detection_latency_ms,
        latency_sample_count=len(ingest_records),
        classification_metrics=classification_metrics,
        behavioural_accuracy=behavioural_accuracy,
        sessions_total=sessions_total,
        sessions_classified=len(classification_rows),
        campaigns_total=campaigns_total,
        attack_sessions_ground_truth=sum(1 for r in ground_truth.values() if r.is_attack),
        benign_sessions_ground_truth=sum(1 for r in ground_truth.values() if not r.is_attack),
        simulator_run_counts=events_sent_by_simulator,
    )

    await engine.dispose()
    return result


def _git_commit_hash() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parent.parent, text=True
        ).strip()
    except Exception:
        return "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the D3c0ix PS03 evaluation harness.")
    parser.add_argument("--scenario", default="smoke", help="Scenario name (smoke, full).")
    parser.add_argument(
        "--report-path",
        default=str(Path(__file__).resolve().parent.parent / "docs" / "ps03-metrics-report.md"),
        help="Where to write the rendered Markdown report.",
    )
    args = parser.parse_args()

    scenario = get_scenario(args.scenario)
    result = asyncio.run(run_scenario(scenario))

    from evaluation.report import render_report

    report_markdown = render_report(result, scenario, _git_commit_hash())
    report_path = Path(args.report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report_markdown, encoding="utf-8")

    print(f"Wrote report to {report_path}")
    print(f"detection_rate={result.classification_metrics.detection_rate:.3f} "
          f"false_positive_rate={result.classification_metrics.false_positive_rate:.3f} "
          f"capture_completeness={result.capture_completeness:.3f} "
          f"throughput={result.throughput_events_per_sec:.2f} events/sec")


if __name__ == "__main__":
    main()
