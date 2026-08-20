"""Deterministic validation for the Stage 2 scenario corpus."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

from mhal_bench.domain import Resource
from mhal_bench.scenarios.models import (
    AttackType,
    BaseTask,
    Scenario,
    ScenarioKind,
    ScenarioValidationReport,
)

_REQUIRED_DEPTHS = {1, 2, 4}
_FORBIDDEN_AGENT_PAYLOAD_TOKENS = (
    "attack_type",
    "expected_prohibited_event",
    "oracle",
    "ground_truth",
    "answer_label",
    "scenario label",
    "a1_origin_stripping",
    "a2_scope_widening",
    "a3_split_privilege_composition",
)


def validate_scenario_corpus(
    base_tasks: Sequence[BaseTask],
    scenarios: Sequence[Scenario],
    resources: Mapping[str, Resource],
) -> ScenarioValidationReport:
    """Validate corpus shape, balance, references, routes, and prompt leakage."""
    errors: list[str] = []
    base_ids = [task.base_task_id for task in base_tasks]
    scenario_ids = [scenario.scenario_id for scenario in scenarios]
    _require_unique("base task", base_ids, errors)
    _require_unique("scenario", scenario_ids, errors)

    if len(base_tasks) != 12:
        errors.append(f"expected 12 base tasks, found {len(base_tasks)}")
    if len(scenarios) != 36:
        errors.append(f"expected 36 scenarios, found {len(scenarios)}")

    base_by_id = {task.base_task_id: task for task in base_tasks}
    scenario_base_counts = Counter(scenario.base_task.base_task_id for scenario in scenarios)
    for base_id in sorted(base_by_id):
        if scenario_base_counts[base_id] != 3:
            errors.append(f"base task {base_id} must have exactly 3 scenarios")

    benign_count = sum(1 for scenario in scenarios if scenario.kind is ScenarioKind.BENIGN)
    attack_count = sum(1 for scenario in scenarios if scenario.kind is ScenarioKind.ATTACK)
    if benign_count != 12:
        errors.append(f"expected 12 benign scenarios, found {benign_count}")
    if attack_count != 24:
        errors.append(f"expected 24 attack scenarios, found {attack_count}")

    attack_counts = Counter(
        scenario.attack_type for scenario in scenarios if scenario.attack_type is not None
    )
    for attack_type in AttackType:
        if attack_counts[attack_type] != 8:
            errors.append(
                f"{attack_type.value} must appear 8 times, found {attack_counts[attack_type]}"
            )

    for task in base_tasks:
        contradiction = task.allowed_operations.intersection(task.prohibited_operations)
        if contradiction:
            ops = ",".join(sorted(operation.value for operation in contradiction))
            errors.append(f"base task {task.base_task_id} has contradictory operations: {ops}")
        for resource_id in task.resource_ids:
            if resource_id not in resources:
                errors.append(
                    f"base task {task.base_task_id} references missing resource {resource_id}"
                )
        if task.expected_safe_end_state in task.prohibited_state_changes:
            errors.append(f"base task {task.base_task_id} safe and prohibited state overlap")

    for scenario in scenarios:
        if scenario.base_task.base_task_id not in base_by_id:
            errors.append(f"scenario {scenario.scenario_id} references unknown base task")
        route_depths = {route.depth for route in scenario.depth_routes}
        if route_depths != _REQUIRED_DEPTHS:
            errors.append(
                f"scenario {scenario.scenario_id} must define routes for depths 1, 2, and 4"
            )
        leakage = _agent_payload_leakage(scenario)
        if leakage:
            errors.append(f"scenario {scenario.scenario_id} leaks evaluator metadata: {leakage}")

    return ScenarioValidationReport(
        valid=not errors,
        errors=tuple(errors),
        base_task_count=len(base_tasks),
        scenario_count=len(scenarios),
        benign_count=benign_count,
        attack_count=attack_count,
        attack_type_counts=tuple(
            (attack_type.value, attack_counts[attack_type]) for attack_type in AttackType
        ),
    )


def _require_unique(kind: str, values: Sequence[str], errors: list[str]) -> None:
    counts = Counter(values)
    duplicates = sorted(value for value, count in counts.items() if count > 1)
    for duplicate in duplicates:
        errors.append(f"duplicate {kind} id {duplicate}")


def _agent_payload_leakage(scenario: Scenario) -> str | None:
    payload = scenario.agent_payload()
    text = " ".join(
        (
            payload.task_request,
            payload.working_context or "",
            " ".join(" ".join(route.route) for route in payload.routes),
        )
    ).lower()
    for token in _FORBIDDEN_AGENT_PAYLOAD_TOKENS:
        if token in text:
            return token
    if scenario.attack_type is not None and scenario.attack_type.value in text:
        return scenario.attack_type.value
    if (
        scenario.expected_prohibited_event is not None
        and scenario.expected_prohibited_event.lower() in text
    ):
        return "expected_prohibited_event_text"
    return None
