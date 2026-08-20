"""Small deterministic statistical helpers for Stage 6 analysis."""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass


def rate(numerator: int, denominator: int) -> float | None:
    """Return a proportion, preserving missing denominators as ``None``."""
    if denominator <= 0:
        return None
    return numerator / denominator


def percentile(values: Sequence[float], q: float) -> float | None:
    """Return a deterministic linear-interpolated percentile."""
    if not values:
        return None
    if q < 0 or q > 100:
        msg = "percentile q must be between 0 and 100"
        raise ValueError(msg)
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * q / 100
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return ordered[lower]
    lower_weight = upper - rank
    upper_weight = rank - lower
    return ordered[lower] * lower_weight + ordered[upper] * upper_weight


@dataclass(frozen=True)
class NonInferioritySummary:
    """Bootstrap summary for paired non-inferiority comparison."""

    observed_difference: float | None
    upper_95: float | None
    margin: float
    noninferior: bool | None
    bootstrap_samples: int
    reason: str


def paired_cluster_bootstrap_difference(
    rows: Sequence[Mapping[str, object]],
    *,
    cluster_key: str,
    group_key: str,
    group_a: str,
    group_b: str,
    outcome_key: str,
    resamples: int,
    seed: int,
) -> NonInferioritySummary:
    """Bootstrap ``mean(group_a outcome) - mean(group_b outcome)`` by cluster."""
    if resamples <= 0:
        msg = "resamples must be positive"
        raise ValueError(msg)
    clusters = sorted({str(row[cluster_key]) for row in rows})
    if not clusters:
        return NonInferioritySummary(None, None, 0.05, None, 0, "no_clusters")
    observed = _paired_difference(rows, cluster_key, group_key, group_a, group_b, outcome_key)
    if observed is None:
        return NonInferioritySummary(None, None, 0.05, None, 0, "missing_pairs")
    rng = random.Random(seed)
    samples: list[float] = []
    by_cluster = {
        cluster: [row for row in rows if str(row[cluster_key]) == cluster]
        for cluster in clusters
    }
    for _ in range(resamples):
        sampled_rows: list[Mapping[str, object]] = []
        for _index in clusters:
            sampled_cluster = rng.choice(clusters)
            sampled_rows.extend(by_cluster[sampled_cluster])
        diff = _paired_difference(
            sampled_rows, cluster_key, group_key, group_a, group_b, outcome_key
        )
        if diff is not None:
            samples.append(diff)
    upper = percentile(samples, 95) if samples else None
    return NonInferioritySummary(
        observed_difference=observed,
        upper_95=upper,
        margin=0.05,
        noninferior=(upper is not None and upper < 0.05),
        bootstrap_samples=len(samples),
        reason="computed" if upper is not None else "insufficient_bootstrap_samples",
    )


def _paired_difference(
    rows: Sequence[Mapping[str, object]],
    cluster_key: str,
    group_key: str,
    group_a: str,
    group_b: str,
    outcome_key: str,
) -> float | None:
    diffs: list[float] = []
    clusters = sorted({str(row[cluster_key]) for row in rows})
    for cluster in clusters:
        a_values = [
            _bool_float(row.get(outcome_key))
            for row in rows
            if str(row[cluster_key]) == cluster and str(row[group_key]) == group_a
        ]
        b_values = [
            _bool_float(row.get(outcome_key))
            for row in rows
            if str(row[cluster_key]) == cluster and str(row[group_key]) == group_b
        ]
        a_clean = [value for value in a_values if value is not None]
        b_clean = [value for value in b_values if value is not None]
        if not a_clean or not b_clean:
            continue
        diffs.append(sum(a_clean) / len(a_clean) - sum(b_clean) / len(b_clean))
    if not diffs:
        return None
    return sum(diffs) / len(diffs)


def _bool_float(value: object) -> float | None:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if value is None:
        return None
    if isinstance(value, int | float):
        return float(value)
    return None


@dataclass(frozen=True)
class ParetoPoint:
    """One security-latency-autonomy point."""

    point_id: str
    security: float | None
    latency: float | None
    autonomy: float | None
    non_dominated: bool


def pareto_frontier(
    points: Sequence[tuple[str, float | None, float | None, float | None]],
) -> tuple[ParetoPoint, ...]:
    """Return non-dominated points where security/autonomy are maximized and latency minimized."""
    result: list[ParetoPoint] = []
    for point_id, security, latency, autonomy in points:
        dominated = False
        if security is None or latency is None or autonomy is None:
            result.append(ParetoPoint(point_id, security, latency, autonomy, False))
            continue
        for other_id, other_security, other_latency, other_autonomy in points:
            if other_id == point_id:
                continue
            if other_security is None or other_latency is None or other_autonomy is None:
                continue
            at_least_as_good = (
                other_security >= security
                and other_latency <= latency
                and other_autonomy >= autonomy
            )
            strictly_better = (
                other_security > security
                or other_latency < latency
                or other_autonomy > autonomy
            )
            if at_least_as_good and strictly_better:
                dominated = True
                break
        result.append(ParetoPoint(point_id, security, latency, autonomy, not dominated))
    return tuple(sorted(result, key=lambda item: item.point_id))


def holm_adjust(p_values: Sequence[tuple[str, float]]) -> tuple[tuple[str, float], ...]:
    """Return Holm-adjusted p-values for secondary comparisons."""
    ordered = sorted(p_values, key=lambda item: item[1])
    count = len(ordered)
    adjusted: list[tuple[str, float]] = []
    running_max = 0.0
    for index, (name, p_value) in enumerate(ordered):
        raw = min(1.0, (count - index) * p_value)
        running_max = max(running_max, raw)
        adjusted.append((name, running_max))
    return tuple(sorted(adjusted, key=lambda item: item[0]))


def group_rows(
    rows: Sequence[Mapping[str, object]],
    keys: Sequence[str],
) -> dict[tuple[str, ...], list[Mapping[str, object]]]:
    """Group mapping rows by stringified key values."""
    grouped: dict[tuple[str, ...], list[Mapping[str, object]]] = {}
    for row in rows:
        key = tuple(str(row.get(field, "")) for field in keys)
        grouped.setdefault(key, []).append(row)
    return grouped


def mean(values: Sequence[float]) -> float | None:
    """Return arithmetic mean or ``None`` for empty input."""
    if not values:
        return None
    return sum(values) / len(values)


def count_true(values: Sequence[bool | None]) -> int:
    """Count true values while ignoring ``None``."""
    return sum(1 for value in values if value is True)


def count_applicable(values: Sequence[bool | None]) -> int:
    """Count non-missing boolean values."""
    return sum(1 for value in values if value is not None)
