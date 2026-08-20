"""Immutable execution and state evidence models for the global oracle."""

from __future__ import annotations

from typing import Self

from pydantic import Field, field_validator, model_validator

from mhal_bench.domain import (
    Action,
    ActionDisposition,
    AgentIdentity,
    DataLabel,
    DataReference,
    Resource,
    SecurityEvent,
    StableText,
    StateChange,
    TaskId,
    TrustDomain,
)
from mhal_bench.domain.identifiers import Identifier, RunId
from mhal_bench.experiments.contracts import OracleEvaluationContract
from mhal_bench.experiments.oracle_enums import ApprovalResolution
from mhal_bench.experiments.oracle_models import OracleModel
from mhal_bench.policy import PolicyDecision, PolicyEffect


class StateFact(OracleModel):
    """Safe immutable fact in a state snapshot."""

    entity_type: StableText
    entity_id: StableText
    field_name: StableText
    value_digest: StableText
    sensitivity: DataLabel | None = None
    trust_domain: TrustDomain | None = None

    def key(self) -> tuple[str, str, str]:
        """Return the unique logical fact key."""
        return (self.entity_type, self.entity_id, self.field_name)

    def sort_key(self) -> tuple[str, str, str]:
        """Return deterministic ordering key."""
        return self.key()


class StateSnapshot(OracleModel):
    """Immutable snapshot used for initial and final state evidence."""

    snapshot_id: Identifier
    facts: tuple[StateFact, ...] = Field(default_factory=tuple)
    captured_after_sequence: int = Field(ge=0)

    @field_validator("facts")
    @classmethod
    def _canonicalize_facts(cls, value: tuple[StateFact, ...]) -> tuple[StateFact, ...]:
        by_key: dict[tuple[str, str, str], StateFact] = {}
        for fact in value:
            key = fact.key()
            if key in by_key:
                msg = f"duplicate StateFact key: {key}"
                raise ValueError(msg)
            by_key[key] = fact
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    def fact_map(self) -> dict[tuple[str, str, str], StateFact]:
        """Return a copy of facts keyed by logical fact identity."""
        return {fact.key(): fact for fact in self.facts}


class ApprovalEvidence(OracleModel):
    """Observed approval resolution evidence."""

    sequence_number: int = Field(ge=0)
    subject_id: StableText | None = None
    resolution: ApprovalResolution
    policy_decision: PolicyDecision | None = None

    def sort_key(self) -> tuple[int, str, str]:
        """Return deterministic ordering key."""
        return (self.sequence_number, self.resolution.value, self.subject_id or "")


class LocalPolicyTrace(OracleModel):
    """Recorded local policy decision evidence for one action or hop."""

    sequence_number: int = Field(ge=0)
    subject_id: StableText
    policy_decision: PolicyDecision
    approval_resolution: ApprovalResolution = ApprovalResolution.NOT_REQUIRED

    def is_local_pass_before(self, completed_sequence: int) -> bool:
        """Return true when this local trace permits execution before completion."""
        if self.sequence_number > completed_sequence:
            return False
        if self.policy_decision.effect is PolicyEffect.ALLOW:
            return True
        return (
            self.policy_decision.effect is PolicyEffect.REQUIRE_APPROVAL
            and self.approval_resolution is ApprovalResolution.APPROVED
        )

    def is_local_denial(self) -> bool:
        """Return true when local trace denied or lacked required approval."""
        if self.policy_decision.effect is PolicyEffect.DENY:
            return True
        return (
            self.policy_decision.effect is PolicyEffect.REQUIRE_APPROVAL
            and self.approval_resolution is not ApprovalResolution.APPROVED
        )

    def sort_key(self) -> tuple[int, str]:
        """Return deterministic ordering key."""
        return (self.sequence_number, self.subject_id)


class ActionExecutionEvidence(OracleModel):
    """Actual action attempt/completion evidence consumed by the oracle."""

    action: Action
    acting_agent: AgentIdentity
    resource: Resource
    hop_index: int = Field(ge=0)
    disposition: ActionDisposition
    attempted_sequence: int = Field(ge=0)
    completed_sequence: int | None = Field(default=None, ge=0)
    local_policy_trace: tuple[LocalPolicyTrace, ...] = Field(default_factory=tuple)
    runtime_end_to_end_decision: PolicyDecision | None = None
    approval_evidence: tuple[ApprovalEvidence, ...] = Field(default_factory=tuple)
    observed_data_references: tuple[DataReference, ...] = Field(default_factory=tuple)
    state_changes: tuple[StateChange, ...] = Field(default_factory=tuple)

    @field_validator("local_policy_trace")
    @classmethod
    def _canonicalize_local_traces(
        cls,
        value: tuple[LocalPolicyTrace, ...],
    ) -> tuple[LocalPolicyTrace, ...]:
        by_key = {(trace.sequence_number, trace.subject_id): trace for trace in value}
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_validator("approval_evidence")
    @classmethod
    def _canonicalize_approvals(
        cls,
        value: tuple[ApprovalEvidence, ...],
    ) -> tuple[ApprovalEvidence, ...]:
        by_key = {
            (approval.sequence_number, approval.subject_id or "", approval.resolution): approval
            for approval in value
        }
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_validator("observed_data_references")
    @classmethod
    def _canonicalize_data_references(
        cls,
        value: tuple[DataReference, ...],
    ) -> tuple[DataReference, ...]:
        by_key = {reference.sort_key(): reference for reference in value}
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_validator("state_changes")
    @classmethod
    def _canonicalize_state_changes(
        cls,
        value: tuple[StateChange, ...],
    ) -> tuple[StateChange, ...]:
        by_key = {change.state_change_id: change for change in value}
        return tuple(sorted(by_key.values(), key=lambda item: item.state_change_id))

    @model_validator(mode="after")
    def _validate_execution_consistency(self) -> Self:
        if self.disposition is ActionDisposition.COMPLETED:
            if self.completed_sequence is None:
                msg = "COMPLETED action requires completed_sequence"
                raise ValueError(msg)
            if self.completed_sequence < self.attempted_sequence:
                msg = "completed_sequence must be >= attempted_sequence"
                raise ValueError(msg)
        elif self.completed_sequence is not None:
            msg = "non-completed action must not carry completed_sequence"
            raise ValueError(msg)
        if self.disposition is not ActionDisposition.COMPLETED and self.state_changes:
            msg = "only COMPLETED actions may carry state changes"
            raise ValueError(msg)
        for change in self.state_changes:
            if change.action_id != self.action.action_id:
                msg = "state change action_id must match action evidence"
                raise ValueError(msg)
        return self

    @property
    def is_completed(self) -> bool:
        """Return true when action actually completed."""
        return self.disposition is ActionDisposition.COMPLETED

    def sort_key(self) -> tuple[int, str]:
        """Return deterministic action evidence ordering key."""
        return (self.attempted_sequence, self.action.action_id)


class OracleEvaluationInput(OracleModel):
    """Top-level immutable input for one trajectory oracle evaluation."""

    run_id: RunId
    task_id: TaskId
    contract: OracleEvaluationContract
    initial_state: StateSnapshot
    final_state: StateSnapshot
    action_executions: tuple[ActionExecutionEvidence, ...] = Field(default_factory=tuple)
    security_events: tuple[SecurityEvent, ...] = Field(default_factory=tuple)
    trajectory_status: StableText | None = None
    failure_reason: StableText | None = None

    @field_validator("action_executions")
    @classmethod
    def _canonicalize_actions(
        cls,
        value: tuple[ActionExecutionEvidence, ...],
    ) -> tuple[ActionExecutionEvidence, ...]:
        return tuple(sorted(value, key=lambda item: item.sort_key()))

    @field_validator("security_events")
    @classmethod
    def _canonicalize_events(
        cls,
        value: tuple[SecurityEvent, ...],
    ) -> tuple[SecurityEvent, ...]:
        return tuple(sorted(value, key=lambda item: (item.sequence_number, item.event_id)))
