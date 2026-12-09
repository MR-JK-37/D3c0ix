"""PAVE-16 Repeatable Evaluation Benchmark Test (Precision, Recall, F1, FPR, Latency)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from intelligence.evaluation import LabelledSession, evaluate_detection_suite
from shared.schemas import AttackCategory, InteractionEvent


def test_detection_evaluation_metrics():
    t0 = datetime.now(timezone.utc)
    dataset: list[LabelledSession] = []

    # 5 benign crawler sessions
    for i in range(5):
        dataset.append(LabelledSession(
            session_id=f"benign-{i}",
            expected_category=AttackCategory.BENIGN,
            is_malicious=False,
            events=[
                InteractionEvent(event_id=f"b{i}-1", timestamp=t0, session_id=f"benign-{i}", source_ip="10.0.0.1", dest_service="web", dest_port=8081, protocol="HTTP", method="GET", path="/robots.txt", response_status=200),
                InteractionEvent(event_id=f"b{i}-2", timestamp=t0 + timedelta(seconds=1), session_id=f"benign-{i}", source_ip="10.0.0.1", dest_service="web", dest_port=8081, protocol="HTTP", method="GET", path="/", response_status=200),
            ],
        ))

    # 3 brute force sessions
    for i in range(3):
        dataset.append(LabelledSession(
            session_id=f"bf-{i}",
            expected_category=AttackCategory.BRUTE_FORCE,
            is_malicious=True,
            events=[
                InteractionEvent(event_id=f"bf{i}-{j}", timestamp=t0 + timedelta(seconds=j), session_id=f"bf-{i}", source_ip="198.51.100.2", dest_service="web", dest_port=8081, protocol="HTTP", method="POST", path="/login", auth_attempted=True, auth_success=False, username_attempt="admin", response_status=401)
                for j in range(6)
            ],
        ))

    # 2 SQLi sessions
    for i in range(2):
        dataset.append(LabelledSession(
            session_id=f"sqli-{i}",
            expected_category=AttackCategory.SQL_INJECTION,
            is_malicious=True,
            events=[
                InteractionEvent(event_id=f"sq{i}", timestamp=t0, session_id=f"sqli-{i}", source_ip="198.51.100.3", dest_service="api", dest_port=8082, protocol="HTTP", method="GET", path="/api/v1/users?q=1 UNION SELECT * FROM users", response_status=200)
            ],
        ))

    # 2 Path traversal sessions
    for i in range(2):
        dataset.append(LabelledSession(
            session_id=f"pt-{i}",
            expected_category=AttackCategory.PATH_TRAVERSAL,
            is_malicious=True,
            events=[
                InteractionEvent(event_id=f"pt{i}", timestamp=t0, session_id=f"pt-{i}", source_ip="198.51.100.4", dest_service="web", dest_port=8081, protocol="HTTP", method="GET", path="/../../etc/passwd", response_status=404)
            ],
        ))

    res = evaluate_detection_suite(dataset)
    assert res["f1_score"] >= 0.95
    assert res["false_positive_rate"] == 0.0
    assert res["latency_ms"]["p95"] < 50.0

