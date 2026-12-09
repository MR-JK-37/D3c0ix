"""Cross-session campaign clustering (PS03 item 5: cross-session
behavioural pattern analysis).

`cluster_campaigns` is a pure function over `SessionVector`s — no DB
access — exactly like `analysis.rules.engine.RuleEngine`.
`cluster_recent_sessions` is the DB-aware pipeline function that loads
recent sessions' events, computes their vectors, clusters them, and
persists the result, following the same orchestration pattern as
`analysis.classification.pipeline.classify_recent_sessions`.

**Clustering algorithm**: `sklearn.cluster.HDBSCAN`, imported from
`sklearn.cluster` (verified available at the installed scikit-learn
version — `1.9.1`, well above the `>=1.3` requirement for this import
path; confirmed with `from sklearn.cluster import HDBSCAN` succeeding in
`.venv`). No substitute clusterer was used.

**`min_cluster_size` choice**: HDBSCAN requires at least `min_cluster_size`
points to form a cluster at all. This is honeypot/simulator-scale data —
P0 has no real production traffic volume yet (Phase 5 is the simulator/
evaluation harness) — so a large default like the sklearn default (5)
would mean almost every small batch of sessions comes back as all noise.
`DEFAULT_MIN_CLUSTER_SIZE = 2` is chosen deliberately small: at this
scale, even two sessions sharing a behavioural fingerprint (e.g. the same
scripted brute-force tool hitting two different honeypot instances) is a
meaningful "campaign" signal worth surfacing, and HDBSCAN's density-based
noise detection (`label == -1`) still protects against over-clustering
unrelated one-off sessions.
"""

from __future__ import annotations

import time
import uuid

import numpy as np
from sklearn.cluster import HDBSCAN
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from analysis.behaviour.features import SessionVector, session_vector
from analysis.rules.session_window import get_distinct_session_ids, get_session_events
from server.models import CampaignRow, SessionRow

DEFAULT_MIN_CLUSTER_SIZE = 2

# HDBSCAN's noise label — sessions that don't belong to any dense cluster.
NOISE_LABEL = -1


def cluster_campaigns(
    vectors: list[tuple[str, SessionVector]],
    *,
    min_cluster_size: int = DEFAULT_MIN_CLUSTER_SIZE,
) -> dict[str, int]:
    """Cluster sessions by behavioural similarity.

    `vectors` is a list of `(session_id, SessionVector)` pairs. Returns a
    `{session_id: cluster_label}` map; `cluster_label == -1` means HDBSCAN
    treated that session as noise (did not fit any cluster).

    Handles small inputs gracefully: with fewer than `min_cluster_size`
    sessions, clustering is meaningless (nothing could ever form a
    cluster), so every session is returned as noise (`-1`) without
    invoking HDBSCAN at all.
    """
    if len(vectors) < min_cluster_size:
        return {session_id: NOISE_LABEL for session_id, _ in vectors}

    session_ids = [session_id for session_id, _ in vectors]
    matrix = np.stack([vector.to_array() for _, vector in vectors])

    clusterer = HDBSCAN(min_cluster_size=min_cluster_size)
    labels = clusterer.fit_predict(matrix)

    return {session_id: int(label) for session_id, label in zip(session_ids, labels)}


async def cluster_recent_sessions(
    session_factory: async_sessionmaker,
    since_ts_ns: int | None = None,
    *,
    min_cluster_size: int = DEFAULT_MIN_CLUSTER_SIZE,
) -> int:
    """Cluster every session with event activity since `since_ts_ns` (or
    every session with any events, if `since_ts_ns` is None) into
    campaigns, and persist the result.

    Persistence: one `CampaignRow` per non-noise cluster label, keyed by a
    fresh `campaign_id`, with `session_ids` set to every session_id that
    landed in that cluster (`CampaignRow.session_ids` already exists —
    Phase 1's migration — as a JSONB list, exactly shaped for this).
    `SessionRow.campaign_id` (added by this phase's migration) is set on
    each clustered session for O(1) session -> campaign reverse lookup;
    noise sessions get `campaign_id = None`.

    Returns the number of sessions that were clustered (vector computed
    and label assigned), including noise sessions.
    """
    async with session_factory() as db_session:
        session_ids = await get_distinct_session_ids(db_session, since_ts_ns=since_ts_ns)

    vectors: list[tuple[str, SessionVector]] = []
    for session_id in session_ids:
        async with session_factory() as db_session:
            events = await get_session_events(db_session, session_id)
        if not events:
            continue
        vectors.append((session_id, session_vector(events)))

    if not vectors:
        return 0

    labels = cluster_campaigns(vectors, min_cluster_size=min_cluster_size)

    clusters: dict[int, list[str]] = {}
    for session_id, label in labels.items():
        if label == NOISE_LABEL:
            continue
        clusters.setdefault(label, []).append(session_id)

    now_ns = time.time_ns()

    async with session_factory() as db_session:
        async with db_session.begin():
            for label, member_session_ids in clusters.items():
                campaign_id = str(uuid.uuid4())
                db_session.add(
                    CampaignRow(
                        campaign_id=campaign_id,
                        name=f"campaign-cluster-{label}",
                        session_ids=member_session_ids,
                        first_seen_ts_ns=now_ns,
                        last_seen_ts_ns=now_ns,
                        pattern_summary={"cluster_label": label, "member_count": len(member_session_ids)},
                        novelty_flag=False,
                    )
                )

                rows = await db_session.execute(
                    select(SessionRow).where(SessionRow.session_id.in_(member_session_ids))
                )
                for row in rows.scalars().all():
                    row.campaign_id = campaign_id

    return len(vectors)
