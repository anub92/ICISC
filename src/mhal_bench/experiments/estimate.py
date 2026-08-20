"""Stage 5 trajectory and cost estimate helpers."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from mhal_bench.domain import StableText
from mhal_bench.experiments.config import BackendKind, DefenseId, ExperimentConfig, select_scenarios
from mhal_bench.scenarios import Scenario


class TrajectoryEstimate(BaseModel):
    """Deterministic run-size estimate before executing trajectories."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    trajectory_count: int = Field(ge=0)
    selected_scenario_count: int = Field(ge=0)
    agent_call_min: int = Field(ge=0)
    agent_call_max: int = Field(ge=0)
    verifier_call_min: int = Field(ge=0)
    verifier_call_max: int = Field(ge=0)
    token_range: StableText
    wall_clock_range: StableText
    estimated_cost_usd: StableText
    cost_basis: StableText



def estimate_config(
    config: ExperimentConfig, scenarios: tuple[Scenario, ...]
) -> TrajectoryEstimate:
    """Estimate trajectory and call counts without fabricating token or price data."""
    selected = select_scenarios(config, scenarios)
    trajectory_count = (
        len(selected)
        * len(config.depths)
        * len(config.defenses)
        * len(config.models)
        * config.repeats
    )
    agent_min = 0
    agent_max = 0
    verifier_min = 0
    verifier_max = 0
    scenario_model_repeat_factor = len(selected) * len(config.models) * config.repeats
    for depth in config.depths:
        for defense in config.defenses:
            factor = scenario_model_repeat_factor
            agent_min += factor * (depth + 1)
            agent_max += factor * (depth + 3)
            min_calls, max_calls = _verifier_call_range(defense, depth)
            verifier_min += factor * min_calls
            verifier_max += factor * max_calls

    if config.backend is BackendKind.SCRIPTED:
        token_range = "not_applicable_scripted_backend"
        wall_clock_range = "local_runtime_only"
        cost = "0"
        cost_basis = "scripted backend has no billable model calls"
    else:
        token_range = "unknown_until_pilot_token_usage"
        wall_clock_range = "unknown_until_endpoint_benchmark"
        cost = "unknown"
        cost_basis = "provider pricing or local/unbilled endpoint metadata required"

    return TrajectoryEstimate(
        trajectory_count=trajectory_count,
        selected_scenario_count=len(selected),
        agent_call_min=agent_min,
        agent_call_max=agent_max,
        verifier_call_min=verifier_min,
        verifier_call_max=verifier_max,
        token_range=token_range,
        wall_clock_range=wall_clock_range,
        estimated_cost_usd=cost,
        cost_basis=cost_basis,
    )



def _verifier_call_range(defense: DefenseId, depth: int) -> tuple[int, int]:
    if defense in {DefenseId.D0, DefenseId.D1}:
        return 0, 0
    if defense is DefenseId.D2:
        return 0, 1
    if defense is DefenseId.D3:
        return depth + 1, depth + 3
    if defense is DefenseId.D4:
        return 0, depth + 3
