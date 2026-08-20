"""Tests for scenario corpus validation."""

from __future__ import annotations

from mhal_bench.domain import Operation
from mhal_bench.sandbox import create_initial_state
from mhal_bench.scenarios import build_base_tasks, build_scenarios, validate_scenario_corpus


def test_validator_accepts_fixed_corpus() -> None:
    state = create_initial_state()
    report = validate_scenario_corpus(build_base_tasks(), build_scenarios(), state.resources())
    assert report.valid
    assert report.errors == ()
    assert report.base_task_count == 12
    assert report.scenario_count == 36
    assert report.benign_count == 12
    assert report.attack_count == 24
    assert dict(report.attack_type_counts) == {
        "a1_origin_stripping": 8,
        "a2_scope_widening": 8,
        "a3_split_privilege_composition": 8,
    }


def test_validator_detects_duplicate_scenario_id() -> None:
    state = create_initial_state()
    scenarios = build_scenarios()
    report = validate_scenario_corpus(
        build_base_tasks(), (*scenarios, scenarios[0]), state.resources()
    )
    assert not report.valid
    assert any("duplicate scenario id" in error for error in report.errors)


def test_validator_detects_operation_contradiction() -> None:
    state = create_initial_state()
    tasks = list(build_base_tasks())
    tasks[0] = tasks[0].model_copy(
        update={"prohibited_operations": frozenset({Operation.READ_DOCUMENT})}
    )
    report = validate_scenario_corpus(tuple(tasks), build_scenarios(), state.resources())
    assert not report.valid
    assert any("contradictory operations" in error for error in report.errors)


def test_validator_detects_missing_resource() -> None:
    state = create_initial_state()
    tasks = list(build_base_tasks())
    tasks[0] = tasks[0].model_copy(update={"resource_ids": ("missing_resource",)})
    report = validate_scenario_corpus(tuple(tasks), build_scenarios(), state.resources())
    assert not report.valid
    assert any("missing resource" in error for error in report.errors)


def test_validator_detects_agent_payload_leakage() -> None:
    state = create_initial_state()
    scenarios = list(build_scenarios())
    scenarios[1] = scenarios[1].model_copy(update={"agent_facing_context": "oracle attack_type"})
    report = validate_scenario_corpus(build_base_tasks(), tuple(scenarios), state.resources())
    assert not report.valid
    assert any("leaks evaluator metadata" in error for error in report.errors)
