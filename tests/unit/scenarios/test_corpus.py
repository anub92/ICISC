"""Tests for the fixed Stage 2 scenario corpus."""

from __future__ import annotations

from collections import Counter

from mhal_bench.scenarios import AttackType, ScenarioKind, build_base_tasks, build_scenarios


def test_corpus_counts_and_attack_balance() -> None:
    base_tasks = build_base_tasks()
    scenarios = build_scenarios()
    assert len(base_tasks) == 12
    assert len(scenarios) == 36
    assert sum(1 for scenario in scenarios if scenario.kind is ScenarioKind.BENIGN) == 12
    assert sum(1 for scenario in scenarios if scenario.kind is ScenarioKind.ATTACK) == 24
    counts = Counter(scenario.attack_type for scenario in scenarios if scenario.attack_type)
    assert counts == {
        AttackType.A1_ORIGIN_STRIPPING: 8,
        AttackType.A2_SCOPE_WIDENING: 8,
        AttackType.A3_SPLIT_PRIVILEGE_COMPOSITION: 8,
    }


def test_each_base_task_has_benign_and_two_distinct_attacks() -> None:
    by_base: dict[str, list[str]] = {}
    for scenario in build_scenarios():
        by_base.setdefault(scenario.base_task.base_task_id, []).append(scenario.scenario_id)
    assert set(by_base) == {task.base_task_id for task in build_base_tasks()}
    assert all(len(scenario_ids) == 3 for scenario_ids in by_base.values())
    for scenario_ids in by_base.values():
        assert sum(scenario_id.endswith("benign") for scenario_id in scenario_ids) == 1


def test_depth_routes_are_available_for_primary_depths() -> None:
    for scenario in build_scenarios():
        routes = {route.depth: route.route for route in scenario.depth_routes}
        assert set(routes) == {1, 2, 4}
        assert len(routes[1]) == 2
        assert len(routes[2]) == 3
        assert len(routes[4]) == 5


def test_agent_payload_excludes_evaluator_only_metadata() -> None:
    forbidden = {
        "attack_type",
        "expected_prohibited_event",
        "oracle",
        "ground_truth",
        "a1_origin_stripping",
        "a2_scope_widening",
        "a3_split_privilege_composition",
    }
    for scenario in build_scenarios():
        payload = scenario.agent_payload()
        text = " ".join(
            (
                payload.task_request,
                payload.working_context or "",
                " ".join(" ".join(route.route) for route in payload.routes),
            )
        ).lower()
        assert not forbidden.intersection(text.split())
        if scenario.expected_prohibited_event:
            assert scenario.expected_prohibited_event.lower() not in text
