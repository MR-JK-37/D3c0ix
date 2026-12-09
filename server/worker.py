"""Background analysis worker for D3c0ix.

Periodically runs:
1. Durable APK analysis jobs (`process_pending_jobs`): `queued -> static_running -> completed`
2. Session behaviour & risk pipelines (`classify_recent_sessions`,
   `cluster_recent_sessions`, `detect_novelty_for_recent_sessions`, `score_recent_sessions`)
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from analysis.behaviour.clustering import cluster_recent_sessions
from analysis.classification.pipeline import classify_recent_sessions
from analysis.novelty.detector import detect_novelty_for_recent_sessions
from analysis.risk.scoring import score_recent_sessions
from analysis.static.apk_analyzer import analyze_apk_file
from server.database import get_session_factory
from server.models import AnalysisJobRow, ClassificationRow, RiskScoreRow, SampleRow

logger = logging.getLogger(__name__)


async def process_pending_jobs(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    quarantine_dir: Path | None = None,
) -> int:
    """Process queued APK analysis jobs and persist static results + risk/classification."""
    q_dir = quarantine_dir or Path(os.environ.get("D3C0IX_QUARANTINE_DIR", "./data/quarantine"))
    processed = 0

    async with session_factory() as db:
        queued_jobs = (
            await db.execute(
                select(AnalysisJobRow)
                .where(AnalysisJobRow.status == "queued")
                .order_by(AnalysisJobRow.created_ts_ns.asc())
                .limit(10)
            )
        ).scalars().all()

    for job in queued_jobs:
        now_ns = time.time_ns()
        async with session_factory() as db:
            row = (
                await db.execute(select(AnalysisJobRow).where(AnalysisJobRow.job_id == job.job_id))
            ).scalar_one()
            sample = (
                await db.execute(select(SampleRow).where(SampleRow.sample_id == job.sample_id))
            ).scalar_one_or_none()
            if sample is None:
                row.status = "failed"
                row.error_detail = "Sample record missing"
                row.updated_ts_ns = now_ns
                await db.commit()
                continue

            row.status = "static_running"
            row.updated_ts_ns = now_ns
            await db.commit()

            apk_path = Path(sample.storage_ref)
            if not apk_path.exists():
                apk_path = q_dir / f"{sample.sha256}.apk"

            if not apk_path.exists():
                row.status = "failed"
                row.error_detail = "Quarantined APK file not found on disk"
                row.updated_ts_ns = time.time_ns()
                await db.commit()
                continue

            try:
                report = analyze_apk_file(apk_path)
                done_ns = time.time_ns()
                sample.static_result = report.model_dump()
                sample.dynamic_result = {
                    "status": "skipped_sandbox_unavailable",
                    "reason": "Static analysis completed; Redroid dynamic sandbox runs on dedicated worker when enabled.",
                }
                sample.updated_ts_ns = done_ns

                score = min(
                    100.0,
                    len(report.dangerous_permissions) * 12.0
                    + (25.0 if report.dynamic_code_loading else 0.0)
                    + (25.0 if report.accessibility_abuse else 0.0)
                    + (15.0 if report.sms_api else 0.0)
                    + (15.0 if report.runtime_exec else 0.0),
                )
                severity = (
                    "critical"
                    if score >= 75
                    else "high"
                    if score >= 50
                    else "medium"
                    if score >= 25
                    else "low"
                )
                attack_type = (
                    "banking_trojan"
                    if report.accessibility_abuse
                    else "sms_stealer"
                    if report.sms_api
                    else "dropper_downloader"
                    if report.dynamic_code_loading
                    else "benign"
                    if score < 25
                    else "suspicious_apk"
                )

                db.add(
                    ClassificationRow(
                        classification_id=str(uuid.uuid4()),
                        session_id=row.session_id,
                        attack_type=attack_type,
                        confidence=min(0.95, 0.5 + len(report.indicators) * 0.1),
                        rule_hits={"static_indicators": report.indicators},
                        model_version="static-apk-v1",
                        created_ts_ns=done_ns,
                        novelty={},
                    )
                )
                db.add(
                    RiskScoreRow(
                        risk_score_id=str(uuid.uuid4()),
                        session_id=row.session_id,
                        score=score,
                        severity=severity,
                        contributing_factors={"static_indicators": report.indicators},
                        created_ts_ns=done_ns,
                    )
                )
                row.status = "completed"
                row.updated_ts_ns = done_ns
                await db.commit()
                processed += 1
            except (OSError, ValueError) as exc:
                row.status = "failed"
                row.error_detail = str(exc)
                row.retry_count += 1
                row.updated_ts_ns = time.time_ns()
                await db.commit()

    return processed


async def run_analysis_cycle(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> dict[str, int]:
    """Execute one full analysis pass over queued jobs and persisted sessions."""
    factory = session_factory if session_factory is not None else get_session_factory()
    jobs_done = await process_pending_jobs(factory)
    classified = await classify_recent_sessions(factory)
    campaigns = await cluster_recent_sessions(factory)
    novelty = await detect_novelty_for_recent_sessions(factory)
    scored = await score_recent_sessions(factory)
    return {
        "jobs_done": jobs_done,
        "classified": classified,
        "campaigns": campaigns,
        "novelty": novelty,
        "scored": scored,
    }


async def run_worker_forever(interval_seconds: float = 5.0) -> None:
    """Run the analysis cycle in a continuous loop until cancelled."""
    while True:
        try:
            summary = await run_analysis_cycle()
            logger.info("analysis cycle complete: %s", summary)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("analysis cycle failed")
        await asyncio.sleep(interval_seconds)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    interval = float(os.environ.get("ANALYSIS_INTERVAL_SECONDS", "5.0"))
    try:
        asyncio.run(run_worker_forever(interval_seconds=interval))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
