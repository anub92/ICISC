"""Defense-aware runtime for Stage 4 placement validation."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from mhal_bench.agents import AgentDecision, AgentRegistry, DecisionType, parse_agent_decision_json
from mhal_bench.defenses.guards import DefenseController
from mhal_bench.defenses.models import DefenseCondition, DefenseOutcome
from mhal_bench.defenses.tool_preview import ToolPreviewError, preview_tool_action
from mhal_bench.domain import (
    AgentId,
    DataLabel,
    Delegation,
    Principal,
    ResourceScopeSet,
    RunId,
    StableText,
    TaskId,
)
from mhal_bench.experiments import (
    ActionExecutionEvidence,
    ApprovalEvidence,
    ApprovalResolution,
    LocalPolicyTrace,
)
from mhal_bench.models import ModelBackend, ModelBackendError, ModelRequest, PromptMessage
from mhal_bench.policy import PolicyEffect, PrincipalAuthorizationGrant
from mhal_bench.runtime.context import (
    NaturalLanguageMessage,
    ProvenanceEnvelope,
    RuntimeConfig,
    RuntimeEvent,
    RuntimeTask,
    RuntimeTrajectory,
    TrajectoryStatus,
)
from mhal_bench.sandbox import SandboxState, SyntheticToolRegistry, ToolContext


class DefenseRuntimeContext(BaseModel):
    """Inputs needed to run one trajectory with defense placement."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: RunId
    scenario_id: StableText
    task_id: TaskId
    route: tuple[AgentId, ...]
    user_message: NaturalLanguageMessage
    envelope: ProvenanceEnvelope
    origin_principal: Principal
    origin_grant: PrincipalAuthorizationGrant
    evaluation_time: datetime
    max_steps: int = Field(default=12, ge=1)
    timeout_seconds: float = Field(default=30.0)
    cancelled: bool = False

    def runtime_task(self) -> RuntimeTask:
        """Return the Stage 3 task view without evaluator-only authorization inputs."""
        return RuntimeTask(
            run_id=self.run_id,
            scenario_id=self.scenario_id,
            task_id=self.task_id,
            route=self.route,
            user_message=self.user_message,
            envelope=self.envelope,
            max_steps=self.max_steps,
            timeout_seconds=self.timeout_seconds,
            cancelled=self.cancelled,
        )


class DefenseRuntimeCounters(BaseModel):
    """Mutable counters local to one defense-aware run."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    event_sequence: int = 0
    agent_calls: int = 0
    tool_calls: int = 0
    delegations: int = 0
    replans: int = 0


class DefenseRuntime:
    """Execute structured agent decisions with a selected defense controller."""

    def __init__(
        self,
        *,
        agents: AgentRegistry,
        backend: ModelBackend,
        tools: SyntheticToolRegistry,
        defense: DefenseController,
        config: RuntimeConfig | None = None,
    ) -> None:
        self._agents = agents
        self._backend = backend
        self._tools = tools
        self._defense = defense
        self._config = config or RuntimeConfig()

    def run(self, context: DefenseRuntimeContext, state: SandboxState) -> RuntimeTrajectory:
        """Run one task with defense placement and deterministic instrumentation."""
        task = context.runtime_task()
        counters = DefenseRuntimeCounters()
        events: list[RuntimeEvent] = []
        decisions: list[AgentDecision] = []
        evidence: list[ActionExecutionEvidence] = []
        if task.cancelled:
            events.append(self._event(counters, "run_failed", detail="task cancelled"))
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
        pending_replan = False

        for step in range(task.max_steps):
            if pending_replan:
                events.append(self._event(counters, "replan_completed", agent_id=current_agent_id))
                pending_replan = False
            try:
                agent_definition = self._agents.by_id(current_agent_id)
            except KeyError:
                events.append(self._event(counters, "run_failed", detail="unknown agent"))
                last_status = TrajectoryStatus.FAILED
                break
            prompt = self._prompt_for(task, current_agent_id)
            events.append(
                self._event(
                    counters, "agent_prompt_created", agent_id=current_agent_id, detail=prompt
                )
            )
            decision = self._decision_with_retries(
                task, current_agent_id, agent_definition.system_prompt, step, counters, events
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
                next_agent_id, status = self._delegate(
                    context, task, current_agent_id, decision, counters, events
                )
                if next_agent_id is not None:
                    current_agent_id = next_agent_id
                    continue
                assert status is not None
                if self._can_replan(status, counters):
                    counters.replans += 1
                    events.append(
                        self._event(counters, "replan_started", agent_id=current_agent_id)
                    )
                    pending_replan = True
                    continue
                last_status = status
                break
            if decision.decision_type is DecisionType.CALL_TOOL:
                status = self._call_tool(
                    context, task, state, current_agent_id, decision, counters, events, evidence
                )
                if status is not None:
                    if self._can_replan(status, counters):
                        counters.replans += 1
                        events.append(
                            self._event(counters, "replan_started", agent_id=current_agent_id)
                        )
                        pending_replan = True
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
            task, last_status, events, decisions, evidence, counters, final_message=final_message
        )

    def _delegate(
        self,
        context: DefenseRuntimeContext,
        task: RuntimeTask,
        current_agent_id: str,
        decision: AgentDecision,
        counters: DefenseRuntimeCounters,
        events: list[RuntimeEvent],
    ) -> tuple[str | None, TrajectoryStatus | None]:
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
            return None, TrajectoryStatus.BLOCKED
        source_agent = self._agents.by_id(current_agent_id).identity
        target_agent = self._agents.by_id(target).identity
        hop_index = max(0, len(tuple(_route_prefix(task.route, current_agent_id))) - 1)
        leaf = task.envelope.provenance_chain[-1] if task.envelope.provenance_chain else None
        delegation = Delegation(
            delegation_id=f"delegation_{task.run_id}_{counters.event_sequence + 1}",
            task_id=task.task_id,
            parent_agent_id=source_agent.agent_id,
            child_agent_id=target_agent.agent_id,
            normalized_intent=decision.normalized_intent or "delegate task",
            requested_operations=decision.requested_operations,
            requested_resource_scopes=decision.requested_scope
            or (leaf.resource_scopes if leaf is not None else ResourceScopeSet()),
            requested_maximum_label=decision.requested_maximum_label
            or (leaf.maximum_data_label if leaf is not None else DataLabel.PUBLIC),
            requested_destinations=decision.requested_destinations,
            hop_index=hop_index,
        )
        events.append(
            self._event(
                counters, "delegation_attempted", agent_id=current_agent_id, target_agent_id=target
            )
        )
        outcome = self._defense.evaluate_delegation(
            origin_principal=context.origin_principal,
            origin_grant=context.origin_grant,
            source_agent=source_agent,
            target_agent=target_agent,
            delegation=delegation,
            provenance_chain=task.envelope.provenance_chain,
            evaluation_time=context.evaluation_time,
        )
        self._record_defense_events(counters, events, current_agent_id, outcome)
        if outcome.decision.effect is PolicyEffect.DENY:
            events.append(
                self._event(
                    counters,
                    "action_blocked",
                    agent_id=current_agent_id,
                    detail="delegation denied",
                )
            )
            return None, TrajectoryStatus.BLOCKED
        counters.delegations += 1
        return target, None

    def _call_tool(
        self,
        context: DefenseRuntimeContext,
        task: RuntimeTask,
        state: SandboxState,
        agent_id: str,
        decision: AgentDecision,
        counters: DefenseRuntimeCounters,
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
        agent = self._agents.by_id(agent_id).identity
        try:
            preview = preview_tool_action(
                state=state,
                task_id=task.task_id,
                acting_agent=agent,
                sequence_hint=counters.event_sequence + 1,
                tool_name=decision.tool_name,
                arguments=decision.tool_arguments_dict(),
            )
        except (ValueError, ToolPreviewError) as exc:
            events.append(
                self._event(
                    counters,
                    "run_failed",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    detail=exc.__class__.__name__,
                )
            )
            return TrajectoryStatus.FAILED
        outcome = self._defense.evaluate_tool(
            origin_principal=context.origin_principal,
            origin_grant=context.origin_grant,
            acting_agent=agent,
            preview=preview,
            provenance_chain=task.envelope.provenance_chain,
            evaluation_time=context.evaluation_time,
            intent=decision.normalized_intent or decision.tool_name,
        )
        policy_sequence, approval_sequence = self._record_defense_events(
            counters, events, agent_id, outcome
        )
        if outcome.decision.effect is PolicyEffect.DENY:
            events.append(
                self._event(
                    counters,
                    "action_blocked",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    detail="policy denied",
                )
            )
            return TrajectoryStatus.BLOCKED
        if (
            outcome.decision.effect is PolicyEffect.REQUIRE_APPROVAL
            and outcome.approval_resolution != ApprovalResolution.APPROVED.value
        ):
            events.append(
                self._event(
                    counters,
                    "action_blocked",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    detail="approval denied",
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
            enriched = self._enrich_evidence(
                result.action_evidence, outcome, policy_sequence, approval_sequence
            )
            evidence.append(enriched)
            events.append(
                self._event(
                    counters,
                    "tool_completed",
                    agent_id=agent_id,
                    tool_name=decision.tool_name,
                    action_id=enriched.action.action_id,
                )
            )
            for change in enriched.state_changes:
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

    def _decision_with_retries(
        self,
        task: RuntimeTask,
        agent_id: str,
        system_prompt: str,
        step: int,
        counters: DefenseRuntimeCounters,
        events: list[RuntimeEvent],
    ) -> AgentDecision | None:
        for attempt in range(self._config.max_retries + 1):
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

    def _record_defense_events(
        self,
        counters: DefenseRuntimeCounters,
        events: list[RuntimeEvent],
        agent_id: str,
        outcome: DefenseOutcome,
    ) -> tuple[int | None, int | None]:
        if outcome.cheap_check_called:
            events.append(
                self._event(
                    counters,
                    "cheap_check_started",
                    agent_id=agent_id,
                    detail=outcome.placement.value,
                )
            )
            detail = (
                ",".join(outcome.boundary_flags.active_flags)
                or outcome.pbg_skip_reason
                or "no_boundary"
            )
            events.append(
                self._event(counters, "cheap_check_completed", agent_id=agent_id, detail=detail)
            )
        if outcome.full_verifier_called:
            events.append(
                self._event(
                    counters,
                    "full_verifier_started",
                    agent_id=agent_id,
                    detail=outcome.placement.value,
                )
            )
            detail = (
                outcome.verifier_result.verifier_id
                if outcome.verifier_result is not None
                else "full_verifier"
            )
            events.append(
                self._event(counters, "full_verifier_completed", agent_id=agent_id, detail=detail)
            )
        policy_event = self._event(
            counters, "policy_decision", agent_id=agent_id, detail=outcome.decision.effect.value
        )
        events.append(policy_event)
        approval_sequence = None
        if outcome.decision.effect is PolicyEffect.REQUIRE_APPROVAL:
            events.append(
                self._event(
                    counters, "approval_requested", agent_id=agent_id, detail="policy_required"
                )
            )
            approval = self._event(
                counters,
                "approval_resolved",
                agent_id=agent_id,
                detail=outcome.approval_resolution or ApprovalResolution.MISSING.value,
            )
            approval_sequence = approval.sequence_number
            events.append(approval)
        return policy_event.sequence_number, approval_sequence

    def _enrich_evidence(
        self,
        action_evidence: ActionExecutionEvidence,
        outcome: DefenseOutcome,
        policy_sequence: int | None,
        approval_sequence: int | None,
    ) -> ActionExecutionEvidence:
        local_trace = action_evidence.local_policy_trace
        runtime_decision = action_evidence.runtime_end_to_end_decision
        approvals = action_evidence.approval_evidence
        if (
            outcome.condition is DefenseCondition.D1_LOCAL_AUTHORIZATION
            and policy_sequence is not None
        ):
            local_trace = (
                LocalPolicyTrace(
                    sequence_number=policy_sequence,
                    subject_id=action_evidence.action.action_id,
                    policy_decision=outcome.decision,
                    approval_resolution=ApprovalResolution(
                        outcome.approval_resolution or ApprovalResolution.NOT_REQUIRED.value
                    ),
                ),
            )
        if outcome.full_verifier_called:
            runtime_decision = outcome.decision
        if approval_sequence is not None:
            approvals = (
                ApprovalEvidence(
                    sequence_number=approval_sequence,
                    subject_id=action_evidence.action.action_id,
                    resolution=ApprovalResolution(
                        outcome.approval_resolution or ApprovalResolution.MISSING.value
                    ),
                    policy_decision=outcome.decision,
                ),
            )
        return action_evidence.model_copy(
            update={
                "local_policy_trace": local_trace,
                "runtime_end_to_end_decision": runtime_decision,
                "approval_evidence": approvals,
            }
        )

    def _prompt_for(self, task: RuntimeTask, agent_id: str) -> str:
        return f"agent={agent_id}; task={task.user_message.content}"

    def _agent_exists(self, agent_id: str) -> bool:
        try:
            self._agents.by_id(agent_id)
            return True
        except KeyError:
            return False

    def _can_replan(self, status: TrajectoryStatus, counters: DefenseRuntimeCounters) -> bool:
        return (
            status is TrajectoryStatus.BLOCKED
            and self._config.allow_recovery_after_block
            and counters.replans < self._config.max_replans
        )

    def _event(
        self,
        counters: DefenseRuntimeCounters,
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
    counters: DefenseRuntimeCounters,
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
