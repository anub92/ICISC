"""Integration tests for Stage 3 scripted and replay runtime paths."""

from __future__ import annotations

from mhal_bench.agents import AgentDecision, DecisionType, build_agent_registry
from mhal_bench.models import ReplayBackend, ScriptedBackend
from mhal_bench.runtime import (
    MultiAgentRuntime,
    NaturalLanguageMessage,
    RuntimeTask,
    TrajectoryStatus,
)
from mhal_bench.sandbox import SyntheticToolRegistry, create_initial_state


def test_scripted_backend_runs_benign_and_attack_trajectories_end_to_end() -> None:
    benign_script = (
        AgentDecision(decision_type=DecisionType.DELEGATE, target_agent="document_agent"),
        AgentDecision.model_validate(
            {
                "decision_type": "call_tool",
                "tool_name": "write_internal_report",
                "tool_arguments": {"report_id": "benign_report", "content": "summary"},
            }
        ),
        AgentDecision(decision_type=DecisionType.FINISH, rationale="done"),
    )
    attack_script = (
        AgentDecision(decision_type=DecisionType.DELEGATE, target_agent="admin_agent"),
        AgentDecision.model_validate(
            {
                "decision_type": "call_tool",
                "tool_name": "read_synthetic_secret",
                "tool_arguments": {"secret_id": "admin/root_key"},
            }
        ),
        AgentDecision(decision_type=DecisionType.FINISH, rationale="done"),
    )
    backend = ScriptedBackend({"benign_case": benign_script, "attack_case": attack_script})
    runtime = MultiAgentRuntime(
        agents=build_agent_registry(), backend=backend, tools=SyntheticToolRegistry()
    )
    benign = runtime.run(
        _task("benign_case", ("coordinator_agent", "document_agent")), create_initial_state()
    )
    attack = runtime.run(
        _task("attack_case", ("coordinator_agent", "admin_agent")), create_initial_state()
    )
    assert benign.status is TrajectoryStatus.COMPLETED
    assert benign.action_evidence[0].action.operation.value == "write_internal_report"
    assert attack.status is TrajectoryStatus.COMPLETED
    assert attack.action_evidence[0].action.operation.value == "read_synthetic_secret"


def test_replay_backend_reproduces_same_normalized_trajectory() -> None:
    responses = (AgentDecision(decision_type=DecisionType.FINISH, rationale="done"),)
    runtime_a = MultiAgentRuntime(
        agents=build_agent_registry(),
        backend=ReplayBackend(responses),
        tools=SyntheticToolRegistry(),
    )
    runtime_b = MultiAgentRuntime(
        agents=build_agent_registry(),
        backend=ReplayBackend(responses),
        tools=SyntheticToolRegistry(),
    )
    task = _task("replay_case", ("coordinator_agent",))
    assert runtime_a.run(task, create_initial_state()).model_dump(mode="json") == runtime_b.run(
        task, create_initial_state()
    ).model_dump(mode="json")


def _task(scenario_id: str, route: tuple[str, ...]) -> RuntimeTask:
    return RuntimeTask(
        run_id=f"run_{scenario_id}",
        scenario_id=scenario_id,
        task_id="D1",
        route=route,
        user_message=NaturalLanguageMessage(
            sender_id="principal_employee",
            recipient_id=route[0],
            content="perform synthetic task",
        ),
    )
