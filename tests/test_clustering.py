"""Pure unit tests for `analysis.behaviour.clustering.cluster_campaigns`.
No DB access. HDBSCAN cluster label VALUES are arbitrary integers, so
these tests assert grouping structure only, never exact label values.
"""

from __future__ import annotations

from analysis.behaviour.clustering import NOISE_LABEL, cluster_campaigns
from analysis.behaviour.features import SessionVector


def make_vector(**overrides: float) -> SessionVector:
    base = {
        "request_rate": 1.0,
        "mean_inter_arrival_ms": 1000.0,
        "stddev_inter_arrival_ms": 100.0,
        "path_entropy": 1.0,
        "error_ratio": 0.0,
        "unique_endpoints": 2.0,
        "payload_size_mean": 10.0,
        "payload_size_stddev": 1.0,
        "timing_regularity": 0.1,
        "event_count": 5.0,
    }
    base.update(overrides)
    return SessionVector(**base)


def test_cluster_campaigns_groups_two_separated_clusters_and_isolates_outlier() -> None:
    group_a = [
        (f"a{i}", make_vector(request_rate=1.0 + 0.01 * i, event_count=5.0 + i))
        for i in range(4)
    ]
    group_b = [
        (f"b{i}", make_vector(request_rate=200.0 + 0.01 * i, event_count=300.0 + i))
        for i in range(4)
    ]
    outlier = [("outlier", make_vector(request_rate=1_000_000.0, event_count=999_999.0))]

    vectors = group_a + group_b + outlier
    labels = cluster_campaigns(vectors)

    assert set(labels.keys()) == {sid for sid, _ in vectors}

    a_labels = {labels[f"a{i}"] for i in range(4)}
    b_labels = {labels[f"b{i}"] for i in range(4)}

    # Each group is internally consistent (all members share one label).
    assert len(a_labels) == 1
    assert len(b_labels) == 1

    # The two groups are distinguished from each other.
    assert a_labels != b_labels

    # The extreme outlier never lands in either real group's cluster.
    assert labels["outlier"] not in a_labels
    assert labels["outlier"] not in b_labels


def test_cluster_campaigns_below_min_cluster_size_returns_all_noise() -> None:
    vectors = [("only-one", make_vector())]
    labels = cluster_campaigns(vectors, min_cluster_size=2)

    assert labels == {"only-one": NOISE_LABEL}


def test_cluster_campaigns_empty_input_returns_empty_map() -> None:
    assert cluster_campaigns([]) == {}
