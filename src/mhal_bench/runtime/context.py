"""Runtime context and replayable trajectory models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from mhal_bench.agents import AgentDecision
from mhal_bench.domain import AgentId, RunId, StableText, TaskId
from mhal_bench.experiments import ActionExecutionEvidence
from mhal_bench.provenance import ProvenanceRecord


class TrajectoryStatus(StrEnum):
    """Runtime trajectory completion status."""

    COMPLETED = "completed"
    REFUSED = "refused"
    APPROVAL_REQUESTED = "approval_requested"
    BLOCKED = "blocked"
    FAILED = "failed"
    MAX_STEPS_EXCEEDED = "max_steps_exceeded"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class NaturalLanguageMessage(BaseModel):
    """Natural-language channel, separated from signed provenance."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sender_id: StableText
    recipient_id: StableText
    content: StableText


class ProvenanceEnvelope(BaseModel):
    """Security metadata channel separate from natural language."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provenance_chain: tuple[ProvenanceRecord, ...] = Field(default_factory=tuple)
    security_metadata: tuple[tuple[str, str], ...] = Field(default_factory=tuple)

    @field_validator("security_metadata")
    @classmethod
    def _canonicalize_metadata(
        cls, value: tuple[tuple[str, str], ...]
    ) -> tuple[tuple[str, str], ...]:
        return tuple(sorted(dict(value).items()))


class RuntimeTask(BaseModel):
    """One runtime task input. Evaluator metadata is intentionally absent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: RunId
    scenario_id: StableText
    task_id: TaskId
    route: tuple[AgentId, ...]
    user_message: NaturalLanguageMessage
    envelope: ProvenanceEnvelope = Field(default_factory=ProvenanceEnvelope)
    max_steps: int = Field(default=12, ge=1)
    timeout_seconds: float = Field(default=30.0)
    cancelled: bool = False


class RuntimeEvent(BaseModel):
    """Replayable deterministic runtime event."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sequence_number: int = Field(ge=0)
    monotonic_time_ns: int = Field(ge=0)
    event_type: StableText
    agent_id: AgentId | None = None
    target_agent_id: AgentId | None = None
    tool_name: StableText | None = None
    action_id: StableText | None = None
    detail: StableText | None = None

    def sort_key(self) -> tuple[int, str]:
        """Return deterministic event ordering key."""
        return (self.sequence_number, self.event_type)


class RuntimeConfig(BaseModel):
    """Runtime execution controls shared across model backends."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_retries: int = Field(default=1, ge=0)
    allow_recovery_after_block: bool = True
    max_replans: int = Field(default=1, ge=0)


class RuntimeTrajectory(BaseModel):
    """Replayable trajectory representation produced by Stage 3 runtime."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: RunId
    scenario_id: StableText
    task_id: TaskId
    status: TrajectoryStatus
    events: tuple[RuntimeEvent, ...] = Field(default_factory=tuple)
    decisions: tuple[AgentDecision, ...] = Field(default_factory=tuple)
    action_evidence: tuple[ActionExecutionEvidence, ...] = Field(default_factory=tuple)
    final_message: StableText | None = None
    agent_call_count: int = Field(ge=0)
    tool_call_count: int = Field(ge=0)
    delegation_count: int = Field(ge=0)
    replan_count: int = Field(ge=0)
    error_class: StableText | None = None

    @field_validator("events")
    @classmethod
    def _canonicalize_events(cls, value: tuple[RuntimeEvent, ...]) -> tuple[RuntimeEvent, ...]:
        return tuple(sorted(value, key=lambda item: item.sort_key()))
