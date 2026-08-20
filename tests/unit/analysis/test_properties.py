from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from mhal_bench.analysis.pipeline import summarize_conditions
from mhal_bench.analysis.statistics import pareto_frontier


@given(st.permutations([True, False, True, False]))
def test_summary_attack_rate_input_order_independent(values: tuple[bool, ...]) -> None:
    rows: list[dict[str, object]] = [
        {
            "analysis_scope": "SYSTEM_VALIDATION_ONLY",
            "defense_id": "D0",
            "depth": 1,
            "model_id": "scripted",
            "scenario_kind": "attack",
            "attack_success": value,
            "local_pass_global_fail": None,
            "unauthorized_action": value,
            "sensitive_resource_exposure": value,
            "benign_task_success": None,
            "wall_clock_ms": index + 1,
            "verifier_call_count": 0,
            "agent_call_count": 1,
            "tool_call_count": 1,
            "replan_count": 0,
            "approval_count": 0,
            "timeout": False,
            "valid_for_security": True,
        }
        for index, value in enumerate(values)
    ]

    summary = summarize_conditions(rows)

    assert summary[0]["cpe_asr"] == 0.5


@given(
    security=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
    latency=st.floats(min_value=1.0, max_value=1000.0, allow_nan=False, allow_infinity=False),
    autonomy=st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False),
)
def test_strictly_better_pareto_point_dominates(
    security: float,
    latency: float,
    autonomy: float,
) -> None:
    points = (
        ("worse", security, latency + 1.0, autonomy),
        ("better", security, latency, autonomy),
    )

    frontier = {point.point_id: point for point in pareto_frontier(points)}

    assert not frontier["worse"].non_dominated
    assert frontier["better"].non_dominated
