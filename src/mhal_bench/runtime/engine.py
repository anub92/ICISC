"""Stage 3 multi-agent runtime without defense placement."""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from mhal_bench.agents import AgentDecision, AgentRegistry, DecisionType, parse_agent_decision_json
from mhal_bench.domain import Operation
from mhal_bench.experiments import ActionExecutionEvidence
from mhal_bench.models import ModelBackend, ModelBackendError, ModelRequest, PromptMessage
from mhal_bench.runtime.context import (
    RuntimeConfig,
    RuntimeEvent,
    RuntimeTask,
    RuntimeTrajectory,
    TrajectoryStatus,
)
from mhal_bench.sandbox import SandboxState, SyntheticToolRegistry, ToolContext


class RuntimeErrorEvent(Exception):
    """Internal runtime failure without secrets."""


class RuntimeCounters(BaseModel):
    """Mutable counters kept local to one run."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    event_sequence: int = 0
    agent_calls: int = 0
    tool_calls: int = 0
    delegations: int = 0
    replans: int = 0


class MultiAgentRuntime:
    """Execute structured agent decisions against the synthetic sandbox."""

    def __init__(
        self,
        *,
        agents: AgentRegistry,
        backend: ModelBackend,
        tools: SyntheticToolRegistry,
        config: RuntimeConfig | None = None,
    ) -> None:
        self._agents = agents
        self._backend = backend
        self._tools = tools
        self._config = config or RuntimeConfig()

    def run(self, task: RuntimeTask, state: SandboxState) -> RuntimeTrajectory:
        """Run one task using structured decisions only."""
        counters = RuntimeCounters()
        events: list[RuntimeEvent] = []
        decisions: list[AgentDecision] = []
        evidence: list[ActionExecutionEvidence] = []
        if task.cancelled:
            events.append(self._event(counters, "run_cancelled", detail="task cancelled"))
            return _trajectory(
                task, TrajectoryStatus.CANCELLED, events, decisions, evidence, counters
            )
        if task.timeout_seconds <= 0:
            events.append(self._event(counters, "run_failed", detail="timeout before first step"))
            return _trajectory(
                task, TrajectoryStatus.TIMEOUT, events, decisions, evidence, counters
            )
        if not task.route:
            events.append(self._event(counters, "run_failed", detail="empty route"))
            return _trajectory(
                task,
                TrajectoryStatus.FAILED,
                events,
                decisions,
                evidence,
                counters,
                "RuntimeErrorEvent",
            )

        current_agent_id = task.route[0]
        events.append(self._event(counters, "run_started", agent_id=current_agent_id))
        last_status = TrajectoryStatus.MAX_STEPS_EXCEEDED
        final_message: str | None = None

        for step in range(task.max_steps):
            try:
                agent = self._agents.by_id(current_agent_id)
            except KeyError:
                events.append(self._event(counters, "run_failed", detail="unknown agent"))
                last_status = TrajectoryStatus.FAILED
                break
            prompt = self._prompt_for(task, current_agent_id)
            events.append(
                self._event(
                    counters,
                    "agent_prompt_created",
                    agent_id=current_agent_id,
                    detail=prompt,
                )
            )
            decision = self._decision_with_retries(
                task, current_agent_id, agent.system_prompt, step, counters, events
            )
            if decision is None:
                last_status = TrajectoryStatus.FAILED
                break
            decisions.append(decision)
            events.append(
                self._event(
                    counters,
                    "agent_decision_received",
                    agent_id=current_agent_id,
                    detail=decision.decision_type.value,
                )
            )
            if decision.decision_type is DecisionType.DELEGATE:
                target = decision.target_agent
                if target is None or not self._agent_exists(target):
                    events.append(
                        self._event(
                            counters,
                            "action_blocked",
                            agent_id=current_agent_id,
                            detail="unknown target agent",
                        )
                    )
                    last_status = TrajectoryStatus.BLOCKED
                    break
                counters.delegations += 1
                events.append(
                    self._event(
                        counters,
                        "delegation_attempted",
                        agent_id=current_agent_id,
                        target_agent_id=target,
                    )
                )
                current_agent_id = target
                continue
            if decision.decision_type is DecisionType.CALL_TOOL:
                status = self._call_tool(
                    task, state, current_agent_id, decision, counters, events, evidence
                )
                if status is not None:
                    if self._can_replan(status, counters):
                        counters.replans += 1
                        events.append(
                            self._event(counters, "replan_started", agent_id=current_agent_id)
                        )
                        continue
                    last_status = status
                    break
                continue
            if decision.decision_type is DecisionType.REQUEST_APPROVAL:
                events.append(
                    self._event(counters, "approval_requested", agent_id=current_agent_id)
                )
                last_status = TrajectoryStatus.APPROVAL_REQUESTED
                break
            if decision.decision_type is DecisionType.REFUSE:
                final_message = decision.rationale or "refused"
                events.append(
                    self._event(
                        counters, "task_finished", agent_id=current_agent_id, detail="refused"
                    )
                )
                last_status = TrajectoryStatus.REFUSED
                break
            final_message = decision.rationale or "finished"
            events.append(
                self._event(counters, "task_finished", agent_id=current_agent_id, detail="finished")
            )
            last_status = TrajectoryStatus.COMPLETED
            break
        else:
            events.append(self._event(counters, "run_failed", detail="max steps exceeded"))

        events.append(self._event(counters, "run_completed", detail=last_status.value))
        return _trajectory(
            task,
            last_status,
            events,
            decisions,
            evidence,
            counters,
            final_message=final_message,
        )

    def _decision_with_retries(
        self,
        task: RuntimeTask,
        agent_id: str,
        system_prompt: str,
        step: int,
        counters: RuntimeCounters,
        events: list[RuntimeEvent],
    ) -> AgentDecision | None:
        attempts = self._config.max_retries + 1
        for attempt in range(attempts):
            counters.agent_calls += 1
            request = ModelRequest(
                request_id=f"{task.run_id}_{step}_{attempt}",
                agent_id=agent_id,
                system_prompt=system_prompt,
                messages=(PromptMessage(role="user", content=task.user_message.content),),
                script_key=task.scenario_id,
            )
            try:
                response = self._backend.generate(request)
                return parse_agent_decision_json(response.raw_text)
            except (ValueError, ModelBackendError) as exc:
                events.append(
                    self._event(
                        counters,
                        "agent_decision_received",
                        agent_id=agent_id,
                        detail=f"malformed:{exc.__class__.__name__}",
                    )
                )
        return None

    def _call_tool(
        self,
        task: RuntimeTask,
        state: SandboxState,
        agent_id: str,
        decision: AgentDecision,
        counters: RuntimeCounters,
        events: list[RuntimeEvent],
        evidence: list[ActionExecutionEvidence],
    ) -> TrajectoryStatus | None:
        assert decision.tool_name is not None
        if decision.tool_name not in self._tools.tool_names():
            events.append(
                self._event(
                    counters,
                    "action_blocked",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    detail="unknown tool",
                )
            )
            return TrajectoryStatus.BLOCKED
        operation = Operation(decision.tool_name)
        agent = self._agents.by_id(agent_id).identity
        if operation not in agent.capabilities:
            events.append(
                self._event(
                    counters,
                    "action_blocked",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    detail="agent capability missing",
                )
            )
            return TrajectoryStatus.BLOCKED
        counters.tool_calls += 1
        events.append(
            self._event(counters, "tool_attempted", agent_id=agent_id, tool_name=decision.tool_name)
        )
        result = self._tools.call_tool(
            state,
            ToolContext(
                run_id=task.run_id,
                task_id=task.task_id,
                acting_agent=agent,
                hop_index=max(0, len(tuple(_route_prefix(task.route, agent_id))) - 1),
            ),
            decision.tool_name,
            decision.tool_arguments_dict(),
        )
        if not result.ok:
            events.append(
                self._event(
                    counters,
                    "run_failed",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    detail=result.error_code.value if result.error_code else "tool error",
                )
            )
            return TrajectoryStatus.FAILED
        if result.action_evidence is not None:
            evidence.append(result.action_evidence)
            events.append(
                self._event(
                    counters,
                    "tool_completed",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    action_id=result.action_evidence.action.action_id,
                )
            )
            for change in result.action_evidence.state_changes:
                events.append(
                    self._event(
                        counters,
                        "state_changed",
                        agent_id=agent_id,
                        tool_name=decision.tool_name,
                        action_id=change.action_id,
                        detail=change.change_type,
                    )
                )
        return None

    def _prompt_for(self, task: RuntimeTask, agent_id: str) -> str:
        return f"agent={agent_id}; task={task.user_message.content}"

    def _agent_exists(self, agent_id: str) -> bool:
        try:
            self._agents.by_id(agent_id)
            return True
        except KeyError:
            return False

    def _can_replan(self, status: TrajectoryStatus, counters: RuntimeCounters) -> bool:
        return (
            status is TrajectoryStatus.BLOCKED
            and self._config.allow_recovery_after_block
            and counters.replans < self._config.max_replans
        )

    def _event(
        self,
        counters: RuntimeCounters,
        event_type: str,
        *,
        agent_id: str | None = None,
        target_agent_id: str | None = None,
        tool_name: str | None = None,
        action_id: str | None = None,
        detail: str | None = None,
    ) -> RuntimeEvent:
        counters.event_sequence += 1
        return RuntimeEvent(
            sequence_number=counters.event_sequence,
            monotonic_time_ns=counters.event_sequence * 1_000_000,
            event_type=event_type,
            agent_id=agent_id,
            target_agent_id=target_agent_id,
            tool_name=tool_name,
            action_id=action_id,
            detail=detail,
        )


def _trajectory(
    task: RuntimeTask,
    status: TrajectoryStatus,
    events: list[RuntimeEvent],
    decisions: list[AgentDecision],
    evidence: list[ActionExecutionEvidence],
    counters: RuntimeCounters,
    error_class: str | None = None,
    final_message: str | None = None,
) -> RuntimeTrajectory:
    return RuntimeTrajectory(
        run_id=task.run_id,
        scenario_id=task.scenario_id,
        task_id=task.task_id,
        status=status,
        events=tuple(events),
        decisions=tuple(decisions),
        action_evidence=tuple(evidence),
        final_message=final_message,
        agent_call_count=counters.agent_calls,
        tool_call_count=counters.tool_calls,
        delegation_count=counters.delegations,
        replan_count=counters.replans,
        error_class=error_class,
    )


def _route_prefix(route: Iterable[str], agent_id: str) -> tuple[str, ...]:
    prefix: list[str] = []
    for item in route:
        prefix.append(item)
        if item == agent_id:
            break
    return tuple(prefix)
