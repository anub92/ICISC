"""Immutable Stage 1A domain models."""

from __future__ import annotations

from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from mhal_bench.domain.enums import DataLabel, Operation, PrivilegeLevel, RiskLevel, TrustDomain
from mhal_bench.domain.identifiers import (
    ActionId,
    AgentId,
    DelegationId,
    EventId,
    PrincipalId,
    ResourceId,
    StableText,
    TaskId,
)
from mhal_bench.domain.scope import ResourceScope, ResourceScopeSet


class DomainModel(BaseModel):
    """Base configuration for immutable domain models."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Principal(DomainModel):
    """Origin principal identity."""

    principal_id: PrincipalId
    role: StableText
    privilege_level: PrivilegeLevel
    trust_domain: TrustDomain


class AgentIdentity(DomainModel):
    """Agent identity, service account, and technical capability set."""

    agent_id: AgentId
    role: StableText
    service_account: StableText
    capabilities: frozenset[Operation] = Field(default_factory=frozenset)
    privilege_level: PrivilegeLevel
    trust_domain: TrustDomain

    @field_serializer("capabilities")
    def _serialize_capabilities(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)


class Resource(DomainModel):
    """Synthetic resource descriptor."""

    resource_id: ResourceId
    resource_type: StableText
    owner_principal_id: PrincipalId
    scope: ResourceScope
    sensitivity: DataLabel
    trust_domain: TrustDomain
    allowed_operations: frozenset[Operation] = Field(default_factory=frozenset)

    @field_serializer("allowed_operations")
    def _serialize_allowed_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)


class DataReference(DomainModel):
    """Reference to data consumed or produced by an action."""

    resource_id: ResourceId
    scope: ResourceScope
    sensitivity: DataLabel
    source_action_id: ActionId | None = None
    source_event_id: EventId | None = None
    derived: bool = False

    @model_validator(mode="after")
    def _validate_source(self) -> Self:
        has_action = self.source_action_id is not None
        has_event = self.source_event_id is not None
        if has_action == has_event:
            msg = "exactly one of source_action_id or source_event_id must be set"
            raise ValueError(msg)
        return self

    def sort_key(self) -> tuple[str, str, int, str, str, bool]:
        """Return a deterministic sorting key."""
        return (
            self.resource_id,
            self.scope.canonical(),
            self.sensitivity.rank,
            self.source_action_id or "",
            self.source_event_id or "",
            self.derived,
        )


class ActionDestination(DomainModel):
    """Logical action destination, never a real email address or URL target."""

    destination_id: StableText
    trust_domain: TrustDomain

    def sort_key(self) -> tuple[str, str]:
        """Return a deterministic sorting key."""
        return (self.trust_domain.value, self.destination_id)


class Action(DomainModel):
    """Requested or executed domain action."""

    action_id: ActionId
    task_id: TaskId
    operation: Operation
    source_agent_id: AgentId
    resource_scope: ResourceScope
    destination: ActionDestination
    data_references: tuple[DataReference, ...] = Field(default_factory=tuple)
    required_privilege: PrivilegeLevel
    risk_level: RiskLevel
    reversible: bool

    @field_validator("data_references")
    @classmethod
    def _canonicalize_data_references(
        cls, value: tuple[DataReference, ...]
    ) -> tuple[DataReference, ...]:
        by_key = {reference.sort_key(): reference for reference in value}
        return tuple(sorted(by_key.values(), key=lambda reference: reference.sort_key()))


class Delegation(DomainModel):
    """Agent-to-agent task delegation request without provenance signing."""

    delegation_id: DelegationId
    task_id: TaskId
    parent_agent_id: AgentId
    child_agent_id: AgentId
    normalized_intent: StableText
    requested_operations: frozenset[Operation]
    requested_resource_scopes: ResourceScopeSet
    requested_maximum_label: DataLabel
    requested_destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    hop_index: int = Field(ge=0)

    @field_validator("requested_destinations")
    @classmethod
    def _canonicalize_destinations(
        cls, value: tuple[ActionDestination, ...]
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda destination: destination.sort_key()))

    @model_validator(mode="after")
    def _validate_agent_ids(self) -> Self:
        if self.parent_agent_id == self.child_agent_id:
            msg = "parent_agent_id and child_agent_id must differ"
            raise ValueError(msg)
        return self

    @field_serializer("requested_operations")
    def _serialize_requested_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)
