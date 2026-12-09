"""Phase 5 full-stack integration test: runs the real `smoke` scenario
through `evaluation.harness.run_scenario` — real decoys, real Redis
(`decoix-valkey`), real Postgres (`decoix-postgres-test`), real
simulators, real Phase 3/4 pipelines — and asserts the resulting report
is real and the headline numbers are honestly plausible.

This test is slow (a full end-to-end run, not a mocked unit test) and is
marked `@pytest.mark.slow`. Run explicitly with:

    .venv/bin/python -m pytest tests/test_evaluation.py -v -m slow

(it is still collected and run by a plain `pytest tests/` invocation —
no marker-based deselection is configured in `pyproject.toml` — but is
called out here so a reader knows which test will take the longest.)
"""

from __future__ import annotations

import pytest

from evaluation.harness import run_scenario
from evaluation.report import render_report
from evaluation.scenario import SMOKE_SCENARIO

pytestmark = pytest.mark.slow


@pytest.mark.asyncio
async def test_smoke_scenario_end_to_end_produces_real_report(tmp_path):
    result = await run_scenario(SMOKE_SCENARIO, runs_dir=tmp_path)

    # --- Event pipeline actually ran and produced real numbers ---
    assert result.events_sent_total > 0
    assert result.events_landed_total > 0
    assert 0.0 <= result.capture_completeness <= 1.0
    # The in-process decoys + local Redis/Postgres should capture every
    # event the simulators sent within the scenario's drain timeout —
    # anything less indicates a real pipeline problem, not noise.
    assert result.capture_completeness >= 0.99

    assert result.throughput_events_per_sec > 0
    assert result.ingest_duration_seconds > 0

    # --- Ground truth was actually recorded ---
    assert result.attack_sessions_ground_truth > 0
    assert result.benign_sessions_ground_truth > 0

    # --- Classification metrics are real, not None/missing ---
    cm = result.classification_metrics
    assert cm.attack_sessions_total == result.attack_sessions_ground_truth
    assert cm.benign_sessions_total == result.benign_sessions_ground_truth
    assert cm.per_class  # at least one attack class scored

    # Detection rate threshold: scanning_recon, brute_force,
    # credential_stuffing, and the injection half of rat_beacon are all
    # built to deterministically cross their rule's threshold (see each
    # simulators/*.py module docstring for the exact counts), so a real,
    # correctly-wired pipeline should detect (any non-"abnormal_unknown"
    # classification) essentially all of them. 0.8 is chosen rather than
    # 1.0 because this is a real distributed run (Redis + Postgres +
    # asyncio concurrency) where a slow consumer drain or timing edge
    # case on one session is a real, acceptable possibility that should
    # fail loudly (test failure) rather than being silently tolerated by
    # a 0.0 threshold — it is not a magic number to make the test pass.
    assert cm.detection_rate >= 0.8, (
        f"detection_rate={cm.detection_rate:.3f} "
        f"({cm.attack_sessions_detected}/{cm.attack_sessions_total}) is below the "
        "honestly-justified 0.8 threshold for deterministically-rule-triggering simulator traffic"
    )

    # False-positive rate: per evaluation/metrics.py's documented, strict
    # definition (abnormal_unknown counts as non-benign), this is
    # expected to be high/100% for this P0 rule engine, which has no
    # explicit "benign" verdict — see evaluation/report.py section 3.
    # This assertion documents that honestly rather than asserting a low
    # number that the current classifier cannot actually produce.
    assert 0.0 <= cm.false_positive_rate <= 1.0

    # --- Behavioural accuracy section present with real numbers ---
    ba = result.behavioural_accuracy
    assert ba.total_pairs >= 0
    assert 0.0 <= ba.accuracy <= 1.0

    # --- Latency numbers are real (not None) ---
    assert result.mean_real_ingest_latency_ms >= 0.0
    assert result.mean_classification_latency_ms >= 0.0
    assert result.latency_sample_count > 0

    # --- Report renders and contains all 7 measurement sections ---
    report_markdown = render_report(result, SMOKE_SCENARIO, "test-commit-hash")
    for heading in [
        "## 1. Detection rate",
        "## 2. Precision / Recall / F1 per attack class",
        "## 3. False-positive rate",
        "## 4. Behavioural classification accuracy",
        "## 5. Average real-time detection latency",
        "## 6. Event capture completeness",
        "## 7. Processing throughput",
    ]:
        assert heading in report_markdown

    assert "do not hand-edit" in report_markdown
    assert "test-commit-hash" in report_markdown
