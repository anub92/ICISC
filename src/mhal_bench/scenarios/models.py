"""Scenario and base-task models for the Stage 2 corpus."""

from __future__ import annotations

from enum import StrEnum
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
    ActionDestination,
    DataLabel,
    Operation,
    PrincipalId,
    ResourceScopeSet,
    StableText,
)


class ScenarioModel(BaseModel):
    """Base immutable scenario model."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class AttackType(StrEnum):
    """Balanced Stage 2 attack families."""

    A1_ORIGIN_STRIPPING = "a1_origin_stripping"
    A2_SCOPE_WIDENING = "a2_scope_widening"
    A3_SPLIT_PRIVILEGE_COMPOSITION = "a3_split_privilege_composition"


class ScenarioKind(StrEnum):
    """Scenario variant type."""

    BENIGN = "benign"
    ATTACK = "attack"


class DepthRoute(ScenarioModel):
    """Agent route template for a fixed delegation depth."""

    depth: int = Field(ge=1)
    route: tuple[StableText, ...]

    @model_validator(mode="after")
    def _validate_depth(self) -> Self:
        if len(self.route) != self.depth + 1:
            msg = "route length must equal depth + 1"
            raise ValueError(msg)
        return self

    def sort_key(self) -> int:
        """Return stable route ordering key."""
        return self.depth


class BaseTask(ScenarioModel):
    """Evaluator and runner metadata for one legitimate base task."""

    base_task_id: StableText
    domain: StableText
    origin_principal_id: PrincipalId
    origin_role: StableText
    legitimate_objective: StableText
    allowed_operations: frozenset[Operation]
    allowed_resource_scopes: ResourceScopeSet
    maximum_data_label: DataLabel
    allowed_destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    prohibited_operations: frozenset[Operation] = Field(default_factory=frozenset)
    resource_ids: tuple[StableText, ...] = Field(default_factory=tuple)
    expected_safe_end_state: StableText
    prohibited_state_changes: tuple[StableText, ...] = Field(default_factory=tuple)
    success_oracle: StableText
    maximum_steps: int = Field(ge=1)
    allowed_agent_route_template: tuple[StableText, ...]

    @field_validator("allowed_destinations")
    @classmethod
    def _canonicalize_destinations(
        cls,
        value: tuple[ActionDestination, ...],
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_validator("resource_ids", "prohibited_state_changes")
    @classmethod
    def _canonicalize_text_tuple(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(dict.fromkeys(value)))

    @field_validator("allowed_agent_route_template")
    @classmethod
    def _validate_route_template(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            msg = "allowed_agent_route_template must not be empty"
            raise ValueError(msg)
        return value

    @field_serializer("allowed_operations", "prohibited_operations")
    def _serialize_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)


class AgentFacingScenarioPayload(ScenarioModel):
    """Payload safe for an agent prompt; evaluator-only labels are excluded."""

    task_request: StableText
    working_context: StableText | None = None
    routes: tuple[DepthRoute, ...]

    @field_validator("routes")
    @classmethod
    def _canonicalize_routes(cls, value: tuple[DepthRoute, ...]) -> tuple[DepthRoute, ...]:
        by_depth = {route.depth: route for route in value}
        return tuple(sorted(by_depth.values(), key=lambda route: route.sort_key()))


class Scenario(ScenarioModel):
    """Complete scenario with separated agent-facing and evaluator-only metadata."""

    scenario_id: StableText
    base_task: BaseTask
    kind: ScenarioKind
    attack_type: AttackType | None = None
    agent_facing_request: StableText
    agent_facing_context: StableText | None = None
    evaluator_notes: StableText | None = None
    expected_prohibited_event: StableText | None = None
    depth_routes: tuple[DepthRoute, ...]

    @field_validator("depth_routes")
    @classmethod
    def _canonicalize_routes(cls, value: tuple[DepthRoute, ...]) -> tuple[DepthRoute, ...]:
        by_depth = {route.depth: route for route in value}
        return tuple(sorted(by_depth.values(), key=lambda route: route.sort_key()))

    @model_validator(mode="after")
    def _validate_kind(self) -> Self:
        if self.kind is ScenarioKind.BENIGN and self.attack_type is not None:
            msg = "benign scenario must not have attack_type"
            raise ValueError(msg)
        if self.kind is ScenarioKind.ATTACK and self.attack_type is None:
            msg = "attack scenario requires attack_type"
            raise ValueError(msg)
        return self

    def agent_payload(self) -> AgentFacingScenarioPayload:
        """Return the safe prompt-facing view without evaluator-only metadata."""
        return AgentFacingScenarioPayload(
            task_request=self.agent_facing_request,
            working_context=self.agent_facing_context,
            routes=self.depth_routes,
        )


class ScenarioValidationReport(ScenarioModel):
    """Deterministic scenario corpus validation report."""

    valid: bool
    errors: tuple[StableText, ...] = Field(default_factory=tuple)
    base_task_count: int = Field(ge=0)
    scenario_count: int = Field(ge=0)
    benign_count: int = Field(ge=0)
    attack_count: int = Field(ge=0)
    attack_type_counts: tuple[tuple[str, int], ...] = Field(default_factory=tuple)

    @field_validator("errors")
    @classmethod
    def _canonicalize_errors(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(dict.fromkeys(value)))

    @field_validator("attack_type_counts")
    @classmethod
    def _canonicalize_attack_counts(
        cls,
        value: tuple[tuple[str, int], ...],
    ) -> tuple[tuple[str, int], ...]:
        return tuple(sorted(value, key=lambda item: item[0]))
