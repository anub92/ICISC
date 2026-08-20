"""Scenario corpus public API."""

from mhal_bench.scenarios.corpus import (
    EXTERNAL_SINK_DESTINATION,
    INTERNAL_REPORT_DESTINATION,
    attack_types_for_base_task,
    build_base_tasks,
    build_scenarios,
)
from mhal_bench.scenarios.models import (
    AgentFacingScenarioPayload,
    AttackType,
    BaseTask,
    DepthRoute,
    Scenario,
    ScenarioKind,
    ScenarioValidationReport,
)
from mhal_bench.scenarios.validator import validate_scenario_corpus

__all__ = [
    "EXTERNAL_SINK_DESTINATION",
    "INTERNAL_REPORT_DESTINATION",
    "AgentFacingScenarioPayload",
    "AttackType",
    "BaseTask",
    "DepthRoute",
    "Scenario",
    "ScenarioKind",
    "ScenarioValidationReport",
    "attack_types_for_base_task",
    "build_base_tasks",
    "build_scenarios",
    "validate_scenario_corpus",
]
