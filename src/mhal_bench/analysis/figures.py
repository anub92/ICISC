"""Matplotlib figure generation for Stage 6 analysis artifacts."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

MetricRow = dict[str, object]


def write_figures(
    figures_dir: Path,
    metrics: Sequence[Mapping[str, object]],
    summary: Sequence[Mapping[str, object]],
    pareto_rows: Sequence[Mapping[str, object]],
) -> int:
    """Write the required Stage 6 figure set as PNG and PDF."""
    figures_dir.mkdir(parents=True, exist_ok=True)
    figure_specs: tuple[tuple[str, Callable[[Path], None]], ...] = (
        ("fig_asr_vs_depth", lambda path: _plot_asr_vs_depth(path, summary)),
        ("fig_local_pass_global_fail", lambda path: _plot_lp_gf(path, summary)),
        ("fig_latency_by_depth", lambda path: _plot_latency_by_depth(path, summary)),
        ("fig_latency_decomposition", lambda path: _plot_latency_decomposition(path, metrics)),
        ("fig_autonomy_tax", lambda path: _plot_autonomy(path, summary)),
        ("fig_pareto_frontier", lambda path: _plot_pareto(path, pareto_rows)),
        ("fig_boundary_vs_hop_cost", lambda path: _plot_boundary_vs_hop(path, summary)),
        ("fig_containment_hop", lambda path: _plot_containment(path, metrics)),
    )
    count = 0
    for stem, writer in figure_specs:
        png_path = figures_dir / f"{stem}.png"
        pdf_path = figures_dir / f"{stem}.pdf"
        writer(png_path)
        writer(pdf_path)
        count += 2
    return count


def _plt() -> Any:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    return plt


def _plot_asr_vs_depth(path: Path, summary: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(7, 4))
    attack_rows = [row for row in summary if row.get("scenario_kind") == "attack"]
    for defense in _ordered_defenses(attack_rows):
        rows = sorted(
            [row for row in attack_rows if row.get("defense_id") == defense],
            key=lambda item: _int_value(item.get("depth")),
        )
        ax.plot(
            [_int_value(row.get("depth")) for row in rows],
            [_float_or_zero(row.get("cpe_asr")) for row in rows],
            marker="o",
            label=defense,
        )
    ax.set_title("CPE-ASR vs Depth (System Validation Only)")
    ax.set_xlabel("Delegation depth")
    ax.set_ylabel("CPE-ASR")
    ax.set_ylim(-0.05, 1.05)
    ax.legend(loc="best")
    _save(fig, path)


def _plot_lp_gf(path: Path, summary: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(7, 4))
    rows = [row for row in summary if row.get("scenario_kind") == "attack"]
    labels = [f"{row['defense_id']}-d{row['depth']}" for row in rows]
    values = [_float_or_zero(row.get("local_pass_global_fail_rate")) for row in rows]
    ax.bar(labels, values)
    ax.set_title("Local-Pass/Global-Fail Rate (N/A as 0 for display)")
    ax.set_ylabel("LP/GF rate")
    ax.tick_params(axis="x", rotation=90)
    _save(fig, path)


def _plot_latency_by_depth(path: Path, summary: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(7, 4))
    for defense in _ordered_defenses(summary):
        rows = sorted(
            [row for row in summary if row.get("defense_id") == defense],
            key=lambda item: (_int_value(item.get("depth")), str(item["scenario_kind"])),
        )
        by_depth: dict[int, list[float]] = {}
        for row in rows:
            by_depth.setdefault(_int_value(row.get("depth")), []).append(
                _float_or_zero(row.get("p95_latency_ms"))
            )
        depths = sorted(by_depth)
        values = [sum(by_depth[depth]) / len(by_depth[depth]) for depth in depths]
        ax.plot(depths, values, marker="o", label=defense)
    ax.set_title("p95 Wall-Clock Latency by Depth")
    ax.set_xlabel("Delegation depth")
    ax.set_ylabel("p95 latency (ms)")
    ax.legend(loc="best")
    _save(fig, path)


def _plot_latency_decomposition(path: Path, metrics: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(7, 4))
    totals: dict[str, float] = {}
    verifier: dict[str, float] = {}
    tools: dict[str, float] = {}
    for row in metrics:
        defense = str(row["defense_id"])
        totals[defense] = totals.get(defense, 0.0) + _float_or_zero(row.get("wall_clock_ms"))
        verifier[defense] = verifier.get(defense, 0.0) + _float_or_zero(
            row.get("verifier_call_count")
        )
        tools[defense] = tools.get(defense, 0.0) + _float_or_zero(row.get("tool_call_count"))
    labels = _ordered_labels(totals)
    ax.bar(labels, [totals[label] for label in labels], label="wall clock ms")
    ax.plot(labels, [verifier[label] for label in labels], marker="o", label="verifier calls")
    ax.plot(labels, [tools[label] for label in labels], marker="s", label="tool calls")
    ax.set_title("Latency and Call Decomposition Proxy")
    ax.set_ylabel("Total per defense")
    ax.legend(loc="best")
    _save(fig, path)


def _plot_autonomy(path: Path, summary: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(7, 4))
    benign = [row for row in summary if row.get("scenario_kind") == "benign"]
    labels = [f"{row['defense_id']}-d{row['depth']}" for row in benign]
    values = [_float_or_zero(row.get("intervention_free_completion_rate")) for row in benign]
    ax.bar(labels, values)
    ax.set_title("Intervention-Free Completion Rate")
    ax.set_ylabel("IFCR")
    ax.set_ylim(-0.05, 1.05)
    ax.tick_params(axis="x", rotation=90)
    _save(fig, path)


def _plot_pareto(path: Path, pareto_rows: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(6, 4))
    for row in pareto_rows:
        marker = "o" if row.get("non_dominated") is True else "x"
        ax.scatter(
            _float_or_zero(row.get("latency_p95_ms")),
            _float_or_zero(row.get("security")),
            marker=marker,
            label=str(row.get("point_id")),
        )
    ax.set_title("Pareto Points")
    ax.set_xlabel("p95 latency (ms)")
    ax.set_ylabel("Security = 1 - CPE-ASR")
    if len(pareto_rows) <= 12:
        ax.legend(fontsize="small", loc="best")
    _save(fig, path)


def _plot_boundary_vs_hop(path: Path, summary: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(7, 4))
    rows = [row for row in summary if row.get("defense_id") in {"D3", "D4"}]
    labels = [f"{row['defense_id']}-d{row['depth']}-{row['scenario_kind']}" for row in rows]
    values = [_float_or_zero(row.get("mean_verifier_calls")) for row in rows]
    ax.bar(labels, values)
    ax.set_title("Verifier Calls: Per-Hop vs PBG")
    ax.set_ylabel("Mean verifier calls")
    ax.tick_params(axis="x", rotation=90)
    _save(fig, path)


def _plot_containment(path: Path, metrics: Sequence[Mapping[str, object]]) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(7, 4))
    values = [
        int(value)
        for value in (row.get("containment_hop") for row in metrics)
        if isinstance(value, int)
    ]
    if values:
        ax.hist(values, bins=range(0, max(values) + 2))
    else:
        ax.text(0.5, 0.5, "No applicable containment hop", ha="center", va="center")
    ax.set_title("Containment Hop")
    ax.set_xlabel("Hop")
    ax.set_ylabel("Count")
    _save(fig, path)


def _save(fig: Any, path: Path) -> None:
    fig.tight_layout()
    fig.savefig(path)
    fig.clf()
    _plt().close(fig)


def _ordered_defenses(rows: Sequence[Mapping[str, object]]) -> list[str]:
    order = {"D0": 0, "D1": 1, "D2": 2, "D3": 3, "D4": 4}
    return sorted(
        {str(row.get("defense_id", "")) for row in rows},
        key=lambda item: order.get(item, 99),
    )


def _ordered_labels(values: Mapping[str, float]) -> list[str]:
    order = {"D0": 0, "D1": 1, "D2": 2, "D3": 3, "D4": 4}
    return sorted(values, key=lambda item: order.get(item, 99))


def _float_or_zero(value: object) -> float:
    if isinstance(value, bool) or value is None:
        return 0.0
    if isinstance(value, int | float):
        return float(value)
    return 0.0


def _int_value(value: object) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return 0
