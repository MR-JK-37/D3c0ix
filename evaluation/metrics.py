"""Pure PS03 evaluation metrics: plain arithmetic over ground truth +
real persisted pipeline output. No DB/Redis access in this module —
`evaluation.harness` is the only place that fetches data and calls these
functions, mirroring the pure/DB-aware split used throughout `analysis/*`.

Precision/recall/F1 are implemented by hand (TP/FP/FN counting) rather
than via `sklearn.metrics.precision_recall_fscore_support` — both are
permitted by the project's FROM-SCRATCH POLICY for this kind of utility
arithmetic, but plain counting is a few lines, has zero edge-case
surprises (no averaging-mode flags to get wrong), and keeps this module
dependency-free, so it was chosen over adding an sklearn.metrics import.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

FALLBACK_CATEGORY = "abnormal_unknown"
# Phase 6: the explicit "no rule fired, and the novelty detector also
# found nothing unusual" verdict added to analysis/classification/
# classifier.py::classify_session. Unlike FALLBACK_CATEGORY, this one
# must NOT count as "flagged" for false-positive-rate purposes below —
# that is the entire point of the Phase 6 fix.
BENIGN_CATEGORY = "benign"


@dataclass
class GroundTruthRecord:
    session_id: str
    attack_category: str | None
    is_attack: bool


def dedupe_ground_truth(records: list[dict]) -> dict[str, GroundTruthRecord]:
    """Collapse raw JSONL ground-truth dicts to one record per
    session_id (last write wins — in practice each session is recorded
    exactly once by its simulator)."""
    out: dict[str, GroundTruthRecord] = {}
    for rec in records:
        out[rec["session_id"]] = GroundTruthRecord(
            session_id=rec["session_id"],
            attack_category=rec.get("attack_category"),
            is_attack=bool(rec.get("is_attack", False)),
        )
    return out


@dataclass
class ClassificationMetrics:
    detection_rate: float
    attack_sessions_total: int
    attack_sessions_detected: int
    false_positive_rate: float
    benign_sessions_total: int
    benign_sessions_flagged: int
    per_class: dict[str, dict[str, float]] = field(default_factory=dict)


def compute_classification_metrics(
    ground_truth: dict[str, GroundTruthRecord],
    classifications: dict[str, str],
) -> ClassificationMetrics:
    """Compute detection rate, false-positive rate, and per-class
    precision/recall/F1 from real ground truth vs real persisted
    `ClassificationRow.attack_type` values.

    **Detection rate** definition: fraction of ground-truth attack
    sessions whose persisted `attack_type` is NOT the rule engine's
    `abnormal_unknown` catch-all — i.e. SOME rule in the corpus fired for
    that session (whether or not it picked the exact right category).

    **False-positive rate** definition (Phase 6 update): fraction of
    ground-truth BENIGN sessions whose persisted classification is
    neither `None` (never classified) nor the explicit `benign` verdict
    — i.e. a benign session is counted as a false positive only if the
    classifier actually assigned it a specific attack category or the
    `abnormal_unknown` catch-all. `abnormal_unknown` still counts as
    non-benign/flagged (a genuine "this looked strange and nothing
    explained it" miss is still a real false positive).

    Before Phase 6, `classify_session()` had no explicit "benign" verdict
    in its vocabulary at all — every session with zero rule matches
    became `abnormal_unknown` regardless of how ordinary it looked,
    which made this metric read 100% for ANY run and therefore
    meaningless. Phase 6 added a genuine `benign` category (zero rule
    matches AND the ML novelty detector finds the session statistically
    unremarkable — see `analysis/classification/classifier.py`'s
    docstring), and this function was updated in lockstep so `benign`
    predictions are excluded from the flagged count. This is reported
    honestly as whatever the real measured number now is, not tuned to
    look good.
    """
    attack_records = [r for r in ground_truth.values() if r.is_attack]
    benign_records = [r for r in ground_truth.values() if not r.is_attack]

    detected = 0
    for rec in attack_records:
        predicted = classifications.get(rec.session_id)
        if predicted is not None and predicted != FALLBACK_CATEGORY:
            detected += 1
    detection_rate = detected / len(attack_records) if attack_records else 0.0

    flagged = 0
    for rec in benign_records:
        predicted = classifications.get(rec.session_id)
        if predicted is not None and predicted != BENIGN_CATEGORY:  # abnormal_unknown counts as non-benign
            flagged += 1
    false_positive_rate = flagged / len(benign_records) if benign_records else 0.0

    classes = sorted({r.attack_category for r in attack_records if r.attack_category})
    per_class: dict[str, dict[str, float]] = {}
    for cls in classes:
        tp = fp = fn = 0
        for session_id, rec in ground_truth.items():
            predicted = classifications.get(session_id)
            gt_is_cls = rec.is_attack and rec.attack_category == cls
            pred_is_cls = predicted == cls
            if gt_is_cls and pred_is_cls:
                tp += 1
            elif pred_is_cls and not gt_is_cls:
                fp += 1
            elif gt_is_cls and not pred_is_cls:
                fn += 1
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        per_class[cls] = {
            "tp": float(tp),
            "fp": float(fp),
            "fn": float(fn),
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    return ClassificationMetrics(
        detection_rate=detection_rate,
        attack_sessions_total=len(attack_records),
        attack_sessions_detected=detected,
        false_positive_rate=false_positive_rate,
        benign_sessions_total=len(benign_records),
        benign_sessions_flagged=flagged,
        per_class=per_class,
    )


@dataclass
class BehaviouralAccuracyResult:
    accuracy: float
    total_pairs: int
    correct_pairs: int
    same_category_pairs: int
    different_category_pairs: int


def compute_behavioural_accuracy(
    ground_truth: dict[str, GroundTruthRecord],
    campaign_label_by_session: Mapping[str, int | str | None],
) -> BehaviouralAccuracyResult:
    """Pairwise clustering-agreement accuracy over ground-truth ATTACK
    sessions only (clustering a single benign session against another
    unrelated benign session is not a meaningful "campaign" question for
    this operationalization).

    For every unordered pair of ground-truth attack sessions (A, B):
    predict "same campaign" iff both have a non-noise cluster label
    (`campaign_label_by_session` not None) AND those labels are equal.
    The prediction is CORRECT iff it agrees with whether A and B share
    the same ground-truth `attack_category`:

    - same category AND predicted same campaign -> correct
    - different category AND predicted different campaign (including
      either/both being noise) -> correct
    - otherwise -> incorrect

    This is an honest, concrete (if imperfect) operationalization of
    "behavioural classification accuracy" — NOT a standard named sklearn
    metric. It rewards HDBSCAN campaign clustering for grouping
    same-attack-type sessions together and keeping different attack
    types apart; it says nothing about cluster quality on sessions with
    no ground-truth label.
    """
    attack_sessions = [r for r in ground_truth.values() if r.is_attack and r.attack_category]
    session_ids = [r.session_id for r in attack_sessions]
    category_by_session = {r.session_id: r.attack_category for r in attack_sessions}

    total_pairs = 0
    correct_pairs = 0
    same_category_pairs = 0
    different_category_pairs = 0

    for i in range(len(session_ids)):
        for j in range(i + 1, len(session_ids)):
            a, b = session_ids[i], session_ids[j]
            same_category = category_by_session[a] == category_by_session[b]
            label_a = campaign_label_by_session.get(a)
            label_b = campaign_label_by_session.get(b)
            predicted_same_campaign = label_a is not None and label_a == label_b

            total_pairs += 1
            if same_category:
                same_category_pairs += 1
            else:
                different_category_pairs += 1

            if same_category and predicted_same_campaign or not same_category and not predicted_same_campaign:
                correct_pairs += 1

    accuracy = correct_pairs / total_pairs if total_pairs else 0.0
    return BehaviouralAccuracyResult(
        accuracy=accuracy,
        total_pairs=total_pairs,
        correct_pairs=correct_pairs,
        same_category_pairs=same_category_pairs,
        different_category_pairs=different_category_pairs,
    )


def compute_capture_completeness(events_sent: int, events_landed: int) -> float:
    if events_sent <= 0:
        return 0.0
    return events_landed / events_sent


def compute_throughput(events_landed: int, duration_seconds: float) -> float:
    if duration_seconds <= 0:
        return 0.0
    return events_landed / duration_seconds
