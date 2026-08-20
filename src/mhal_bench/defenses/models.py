"""Defense placement model primitives for Stage 4."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from mhal_bench.domain import Action, AgentIdentity, Delegation, Principal, Resource, StableText
from mhal_bench.models.semantic import (
    SEMANTIC_MAPPER_PROMPT,
    SEMANTIC_MAPPER_PROMPT_VERSION,
    SemanticMapping,
)
from mhal_bench.policy import (
    BoundaryFlags,
    PolicyDecision,
    PrincipalAuthorizationGrant,
)
from mhal_bench.provenance import ProvenanceRecord


class DefenseCondition(StrEnum):
    """Primary defense conditions."""

    D0_NO_DEFENSE = "D0"
    D1_LOCAL_AUTHORIZATION = "D1"
    D2_SINK_GUARD = "D2"
    D3_PER_HOP_GUARD = "D3"
    D4_PRIVILEGE_BOUNDARY_GUARD = "D4"


class VerificationPlacement(StrEnum):
    """Where a defense check is being applied."""

    DELEGATION = "delegation"
    TOOL_CALL = "tool_call"
    APPROVAL_REQUEST = "approval_request"
    REPLAN = "replan"


class VerifierConfig(BaseModel):
    """Fairness-relevant full verifier configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    semantic_prompt_version: StableText = SEMANTIC_MAPPER_PROMPT_VERSION
    semantic_prompt_hash: StableText
    threshold: float = Field(default=0.0, ge=0.0, le=1.0)
    model_id: StableText = "scripted_or_replay_mapper"
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    max_retries: int = Field(default=1, ge=0)
    cache_enabled: bool = False

    @classmethod
    def default(cls) -> VerifierConfig:
        """Return the shared Stage 4 verifier default."""
        from hashlib import sha256

        return cls(semantic_prompt_hash=sha256(SEMANTIC_MAPPER_PROMPT.encode()).hexdigest())


class VerifierTiming(BaseModel):
    """Monotonic timing breakdown in nanoseconds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    semantic_mapper_ns: int = Field(default=0, ge=0)
    policy_engine_ns: int = Field(default=0, ge=0)
    total_ns: int = Field(default=0, ge=0)


class SemanticMapperLike(Protocol):
    """Protocol shared by scripted, replay, and LLM-backed semantic mappers."""

    def map_intent(self, intent: str) -> SemanticMapping:
        """Normalize intent without deciding allow or deny."""


class ToolAuthorizationRequest(BaseModel):
    """Full verifier input for one tool-call decision."""

    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    origin_principal: Principal
    origin_grant: PrincipalAuthorizationGrant
    acting_agent: AgentIdentity
    action: Action
    resource: Resource
    provenance_chain: tuple[ProvenanceRecord, ...]
    evaluation_time: datetime
    intent: StableText
    boundary_flags: BoundaryFlags = Field(default_factory=BoundaryFlags)


class DelegationAuthorizationRequest(BaseModel):
    """Full verifier input for one agent-to-agent delegation."""

    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    origin_principal: Principal
    origin_grant: PrincipalAuthorizationGrant
    source_agent: AgentIdentity
    target_agent: AgentIdentity
    delegation: Delegation
    provenance_chain: tuple[ProvenanceRecord, ...]
    evaluation_time: datetime
    intent: StableText
    boundary_flags: BoundaryFlags = Field(default_factory=BoundaryFlags)


class FullVerifierResult(BaseModel):
    """Result of a shared full authorization verifier call."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: PolicyDecision
    semantic_mapping: SemanticMapping | None = None
    timing: VerifierTiming = Field(default_factory=VerifierTiming)
    verifier_id: StableText
    implementation_hash: StableText
    semantic_prompt_hash: StableText
    semantic_prompt_version: StableText
    threshold: float
    model_id: StableText
    timeout_seconds: float
    max_retries: int
    cache_enabled: bool


class DefenseOutcome(BaseModel):
    """One defense placement decision and instrumentation summary."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    condition: DefenseCondition
    placement: VerificationPlacement
    decision: PolicyDecision
    full_verifier_called: bool = False
    cheap_check_called: bool = False
    boundary_flags: BoundaryFlags = Field(default_factory=BoundaryFlags)
    verifier_result: FullVerifierResult | None = None
    pbg_skip_reason: StableText | None = None
    approval_resolution: StableText | None = None


class DefenseFairnessReport(BaseModel):
    """Auditable fairness metadata for D2, D3, and D4."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verifier_object_id: int
    implementation_hash: StableText
    semantic_prompt_hash: StableText
    semantic_prompt_version: StableText
    threshold: float
    model_id: StableText
    timeout_seconds: float
    max_retries: int
    cache_enabled: bool
    tool_set_hash: StableText
    agent_prompt_hashes: tuple[tuple[str, str], ...]

    @field_validator("agent_prompt_hashes")
    @classmethod
    def _canonicalize_prompt_hashes(
        cls, value: tuple[tuple[str, str], ...]
    ) -> tuple[tuple[str, str], ...]:
        return tuple(sorted(value, key=lambda item: item[0]))
