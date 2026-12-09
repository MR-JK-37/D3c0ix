"""Append-only JSONL ground-truth recorder for Phase 5 simulators.

Every simulator calls `record_ground_truth()` once per logical "session"
it generates, so `evaluation.harness` has a real, known-label dataset to
score the Phase 3/4 pipelines (`classify_recent_sessions`,
`cluster_recent_sessions`, `detect_novelty_for_recent_sessions`,
`score_recent_sessions`) against. This module never touches the
database or Redis — it is a pure file-append utility, independent of the
rest of the pipeline, so ground truth can never accidentally be
influenced by what the pipeline itself decided.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

_write_lock = threading.Lock()

DEFAULT_RUNS_DIR_ENV = "D3C0IX_EVAL_RUNS_DIR"
DEFAULT_RUNS_DIR = Path(__file__).resolve().parent.parent / "evaluation" / "runs"


def ground_truth_path_for_scenario(scenario: str, *, runs_dir: str | Path | None = None) -> Path:
    """Return the default ground-truth JSONL path for a named scenario run:
    `<runs_dir>/<scenario>/ground_truth.jsonl`. `runs_dir` defaults to the
    `D3C0IX_EVAL_RUNS_DIR` env var, falling back to `evaluation/runs/`.
    """
    base = Path(runs_dir) if runs_dir is not None else Path(
        os.environ.get(DEFAULT_RUNS_DIR_ENV, str(DEFAULT_RUNS_DIR))
    )
    return base / scenario / "ground_truth.jsonl"


def record_ground_truth(
    scenario: str,
    session_id: str,
    attack_category: str | None,
    is_attack: bool,
    *,
    path: str | Path | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one ground-truth record for `session_id` to the scenario's
    JSONL file (created, including parent directories, on first write).

    Returns the record that was written, so callers/tests can assert on
    it directly without re-reading the file.
    """
    resolved_path = Path(path) if path is not None else ground_truth_path_for_scenario(scenario)
    resolved_path.parent.mkdir(parents=True, exist_ok=True)

    record: dict[str, Any] = {
        "scenario": scenario,
        "session_id": session_id,
        "attack_category": attack_category,
        "is_attack": is_attack,
        "recorded_ts_ns": time.time_ns(),
    }
    if extra:
        record.update(extra)

    line = json.dumps(record)
    with _write_lock:
        with open(resolved_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    return record


def read_ground_truth(path: str | Path) -> list[dict[str, Any]]:
    """Read every ground-truth record back from a JSONL file. Returns an
    empty list if the file does not exist (a run with zero recorded
    sessions is a valid, if unusual, state)."""
    resolved_path = Path(path)
    if not resolved_path.exists():
        return []

    records: list[dict[str, Any]] = []
    with open(resolved_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            records.append(json.loads(line))
    return records
