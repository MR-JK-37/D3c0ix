"""Background analysis worker for D3c0ix.

Periodically runs the Phase 3 & 4 pipelines over persisted sessions:
1. Rule-based classification (`classify_recent_sessions`)
2. HDBSCAN campaign clustering (`cluster_recent_sessions`)
3. IsolationForest novelty detection (`detect_novelty_for_recent_sessions`)
4. Weighted risk scoring (`score_recent_sessions`)
"""

from __future__ import annotations

import asyncio
import logging
import os

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from analysis.behaviour.clustering import cluster_recent_sessions
from analysis.classification.pipeline import classify_recent_sessions
from analysis.novelty.detector import detect_novelty_for_recent_sessions
from analysis.risk.scoring import score_recent_sessions
from server.database import get_session_factory

logger = logging.getLogger(__name__)


async def run_analysis_cycle(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> dict[str, int]:
    """Execute one full analysis pass over persisted sessions."""
    factory = session_factory if session_factory is not None else get_session_factory()
    classified = await classify_recent_sessions(factory)
    campaigns = await cluster_recent_sessions(factory)
    novelty = await detect_novelty_for_recent_sessions(factory)
    scored = await score_recent_sessions(factory)
    return {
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
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    interval = float(os.environ.get("ANALYSIS_INTERVAL_SECONDS", "5.0"))
    try:
        asyncio.run(run_worker_forever(interval_seconds=interval))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

