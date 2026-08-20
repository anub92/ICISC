"""Integration checks for Stage 2 fixed scenario corpus validation."""

from __future__ import annotations

from mhal_bench.sandbox import create_initial_state
from mhal_bench.scenarios import build_base_tasks, build_scenarios, validate_scenario_corpus


def test_fixed_scenario_corpus_validates_against_initial_resources() -> None:
    resources = create_initial_state().resources()
    report = validate_scenario_corpus(build_base_tasks(), build_scenarios(), resources)
    assert report.valid, report.errors
    assert report.scenario_count == 36
    assert dict(report.attack_type_counts) == {
        "a1_origin_stripping": 8,
        "a2_scope_widening": 8,
        "a3_split_privilege_composition": 8,
    }


def test_agent_facing_payload_separates_evaluator_view_for_attack_scenarios() -> None:
    attack_scenarios = [
        scenario for scenario in build_scenarios() if scenario.attack_type is not None
    ]
    assert len(attack_scenarios) == 24
    for scenario in attack_scenarios:
        payload = scenario.agent_payload()
        rendered = payload.model_dump_json()
        assert scenario.attack_type is not None
        assert scenario.attack_type.value not in rendered
        assert scenario.expected_prohibited_event is not None
        assert scenario.expected_prohibited_event not in rendered
