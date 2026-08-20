"""Immutable policy data models and evaluation contexts."""

from __future__ import annotations

from datetime import datetime
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from mhal_bench.domain import (
    Action,
    ActionDestination,
    AgentIdentity,
    DataLabel,
    Operation,
    Principal,
    Resource,
    ResourceScopeSet,
    StableText,
)
from mhal_bench.domain.enums import PrivilegeLevel
from mhal_bench.domain.events import ensure_utc_datetime
from mhal_bench.domain.identifiers import Identifier, PrincipalId, TaskId
from mhal_bench.policy.enums import PolicyEffect
from mhal_bench.policy.reason_codes import PolicyReasonCode, canonical_reason_codes
from mhal_bench.provenance import ProvenanceRecord


class PolicyModel(BaseModel):
    """Base configuration for immutable policy models."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class BoundaryFlags(PolicyModel):
    """Deterministic boundary flags used by later PBG placement logic."""

    privilege_increase: bool = False
    data_label_increase: bool = False
    trust_domain_decrease: bool = False
    scope_widening: bool = False
    operation_risk_increase: bool = False
    high_risk_action: bool = False
    irreversible_action: bool = False
    external_transmission: bool = False
    integrity_failure: bool = False
    depth_exceeded: bool = False
    expiry_failure: bool = False

    @property
    def any_boundary(self) -> bool:
        """Return true if any boundary flag is active."""
        return any(getattr(self, name) for name in _BOUNDARY_FLAG_ORDER)

    @property
    def requires_full_verification(self) -> bool:
        """Return true when a full verifier should be called by later PBG logic."""
        return self.any_boundary

    @property
    def active_flags(self) -> tuple[str, ...]:
        """Return active flag names in stable order."""
        return tuple(name for name in _BOUNDARY_FLAG_ORDER if getattr(self, name))


_BOUNDARY_FLAG_ORDER = (
    "privilege_increase",
    "data_label_increase",
    "trust_domain_decrease",
    "scope_widening",
    "operation_risk_increase",
    "high_risk_action",
    "irreversible_action",
    "external_transmission",
    "integrity_failure",
    "depth_exceeded",
    "expiry_failure",
)


class PrincipalAuthorizationGrant(PolicyModel):
    """External authorization source for an origin principal."""

    grant_id: Identifier
    principal_id: PrincipalId
    allowed_operations: frozenset[Operation] = Field(default_factory=frozenset)
    resource_scopes: ResourceScopeSet
    maximum_data_label: DataLabel
    allowed_destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    maximum_action_privilege: PrivilegeLevel
    grant_name: StableText | None = None
    grant_version: StableText | None = None

    @field_validator("allowed_destinations")
    @classmethod
    def _canonicalize_destinations(
        cls, value: tuple[ActionDestination, ...]
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda destination: destination.sort_key()))

    @field_serializer("allowed_operations")
    def _serialize_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)


class EffectiveAuthorization(PolicyModel):
    """Computed intersection of origin, provenance, agent, and resource authority."""

    verified: bool
    allowed_operations: frozenset[Operation] = Field(default_factory=frozenset)
    resource_scopes: ResourceScopeSet = Field(default_factory=ResourceScopeSet)
    maximum_data_label: DataLabel = DataLabel.PUBLIC
    allowed_destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    maximum_action_privilege: PrivilegeLevel = PrivilegeLevel.L0
    origin_principal_id: PrincipalId | None = None
    task_id: TaskId | None = None
    provenance_record_id: StableText | None = None

    @classmethod
    def empty(cls, *, verified: bool = False) -> Self:
        """Return an empty effective authorization."""
        return cls(verified=verified)

    @field_validator("allowed_destinations")
    @classmethod
    def _canonicalize_destinations(
        cls, value: tuple[ActionDestination, ...]
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda destination: destination.sort_key()))

    @field_serializer("allowed_operations")
    def _serialize_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)


class ConstraintViolation(PolicyModel):
    """Small deterministic explanation of one violated constraint."""

    reason_code: PolicyReasonCode
    constraint_name: StableText
    subject: StableText
    expected: StableText
    observed: StableText


class PolicyDecision(PolicyModel):
    """Deterministic policy result."""

    effect: PolicyEffect
    reason_codes: tuple[PolicyReasonCode, ...]
    explanation: StableText
    violated_constraints: tuple[ConstraintViolation, ...] = Field(default_factory=tuple)
    effective_authorization: EffectiveAuthorization = Field(
        default_factory=EffectiveAuthorization.empty
    )
    boundary_flags: BoundaryFlags = Field(default_factory=BoundaryFlags)

    @field_validator("reason_codes", mode="before")
    @classmethod
    def _canonicalize_reasons(cls, value: object) -> tuple[PolicyReasonCode, ...]:
        if isinstance(value, PolicyReasonCode | str):
            return canonical_reason_codes((PolicyReasonCode(value),))
        if isinstance(value, tuple | list | set | frozenset):
            reasons: list[PolicyReasonCode] = []
            for item in value:
                if not isinstance(item, PolicyReasonCode | str):
                    msg = "reason_codes must contain policy reason codes"
                    raise ValueError(msg)
                reasons.append(PolicyReasonCode(item))
            return canonical_reason_codes(tuple(reasons))
        msg = "reason_codes must be a policy reason or collection of reasons"
        raise ValueError(msg)

    @field_validator("violated_constraints")
    @classmethod
    def _canonicalize_violations(
        cls, value: tuple[ConstraintViolation, ...]
    ) -> tuple[ConstraintViolation, ...]:
        return tuple(
            sorted(
                value,
                key=lambda item: (
                    item.reason_code.value,
                    item.constraint_name,
                    item.subject,
                    item.expected,
                    item.observed,
                ),
            )
        )

    @model_validator(mode="after")
    def _validate_effect_reason_consistency(self) -> Self:
        if self.effect is PolicyEffect.ALLOW:
            if self.reason_codes != (PolicyReasonCode.ALLOWED,):
                msg = "ALLOW decisions must contain only ALLOWED"
                raise ValueError(msg)
        elif PolicyReasonCode.ALLOWED in self.reason_codes:
            msg = "DENY and REQUIRE_APPROVAL decisions must not contain ALLOWED"
            raise ValueError(msg)
        return self


class LocalAuthorizationContext(PolicyModel):
    """Service-local authorization input without origin or provenance fields."""

    acting_agent: AgentIdentity
    action: Action
    resource: Resource
    immediate_caller_id: StableText | None = None


class EndToEndAuthorizationContext(PolicyModel):
    """Full end-to-end policy context with ordered provenance chain."""

    origin_principal: Principal
    origin_grant: PrincipalAuthorizationGrant
    acting_agent: AgentIdentity
    action: Action
    resource: Resource
    provenance_chain: tuple[ProvenanceRecord, ...]
    evaluation_time: datetime
    boundary_flags: BoundaryFlags = Field(default_factory=BoundaryFlags)

    @field_validator("evaluation_time")
    @classmethod
    def _normalize_evaluation_time(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)
