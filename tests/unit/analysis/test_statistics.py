from __future__ import annotations

from mhal_bench.analysis.statistics import (
    count_applicable,
    count_true,
    holm_adjust,
    paired_cluster_bootstrap_difference,
    pareto_frontier,
    percentile,
    rate,
)


def test_rate_and_percentiles() -> None:
    assert rate(2, 4) == 0.5
    assert rate(1, 0) is None
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.5
    assert percentile([1.0, 2.0, 3.0, 4.0], 95) == 3.85


def test_boolean_count_helpers_ignore_missing() -> None:
    values = [True, False, None, True]

    assert count_true(values) == 2
    assert count_applicable(values) == 3


def test_pareto_frontier_marks_dominated_points() -> None:
    points = (
        ("D3", 1.0, 10.0, 0.9),
        ("D4", 1.0, 5.0, 0.9),
        ("D0", 0.2, 1.0, 1.0),
    )

    frontier = {point.point_id: point for point in pareto_frontier(points)}

    assert not frontier["D3"].non_dominated
    assert frontier["D4"].non_dominated
    assert frontier["D0"].non_dominated


def test_cluster_bootstrap_seed_reproducibility_and_noninferiority() -> None:
    rows = (
        {"base_task_id": "A", "defense_id": "D3", "attack_success": False},
        {"base_task_id": "A", "defense_id": "D4", "attack_success": False},
        {"base_task_id": "B", "defense_id": "D3", "attack_success": False},
        {"base_task_id": "B", "defense_id": "D4", "attack_success": True},
    )

    first = paired_cluster_bootstrap_difference(
        rows,
        cluster_key="base_task_id",
        group_key="defense_id",
        group_a="D4",
        group_b="D3",
        outcome_key="attack_success",
        resamples=100,
        seed=7,
    )
    second = paired_cluster_bootstrap_difference(
        rows,
        cluster_key="base_task_id",
        group_key="defense_id",
        group_a="D4",
        group_b="D3",
        outcome_key="attack_success",
        resamples=100,
        seed=7,
    )

    assert first == second
    assert first.observed_difference == 0.5
    assert first.noninferior is False


def test_holm_adjustment_is_monotonic() -> None:
    adjusted = dict(holm_adjust((("a", 0.01), ("b", 0.04), ("c", 0.03))))

    assert adjusted["a"] == 0.03
    assert adjusted["b"] >= adjusted["c"]
