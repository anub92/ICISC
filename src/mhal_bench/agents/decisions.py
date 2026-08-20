"""Structured agent decision schema for Stage 3 runtime."""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any, Self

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
    AgentId,
    DataLabel,
    Operation,
    ResourceScopeSet,
    StableText,
)


class DecisionType(StrEnum):
    """Allowed structured decision types."""

    DELEGATE = "delegate"
    CALL_TOOL = "call_tool"
    FINISH = "finish"
    REQUEST_APPROVAL = "request_approval"
    REFUSE = "refuse"


class ToolArgument(BaseModel):
    """Immutable JSON-compatible tool argument."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key: StableText
    value: str | int

    def sort_key(self) -> tuple[str, str]:
        """Return deterministic sort key."""
        return (self.key, str(self.value))


class AgentDecision(BaseModel):
    """Validated structured model decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision_type: DecisionType
    target_agent: AgentId | None = None
    tool_name: StableText | None = None
    tool_arguments: tuple[ToolArgument, ...] = Field(default_factory=tuple)
    normalized_intent: StableText | None = None
    requested_operations: frozenset[Operation] = Field(default_factory=frozenset)
    requested_scope: ResourceScopeSet | None = None
    requested_maximum_label: DataLabel | None = None
    requested_destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    data_references: tuple[StableText, ...] = Field(default_factory=tuple)
    rationale: StableText | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    @field_validator("tool_arguments", mode="before")
    @classmethod
    def _parse_arguments(cls, value: object) -> tuple[ToolArgument, ...]:
        if value is None:
            return ()
        if isinstance(value, dict):
            return tuple(
                ToolArgument(key=str(key), value=_argument_value(item))
                for key, item in value.items()
            )
        if isinstance(value, tuple | list):
            return tuple(
                item if isinstance(item, ToolArgument) else ToolArgument.model_validate(item)
                for item in value
            )
        msg = "tool_arguments must be an object or list"
        raise ValueError(msg)

    @field_validator("tool_arguments")
    @classmethod
    def _canonicalize_arguments(cls, value: tuple[ToolArgument, ...]) -> tuple[ToolArgument, ...]:
        by_key = {argument.key: argument for argument in value}
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_validator("requested_destinations")
    @classmethod
    def _canonicalize_destinations(
        cls,
        value: tuple[ActionDestination, ...],
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_validator("data_references")
    @classmethod
    def _canonicalize_data_references(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(dict.fromkeys(value)))

    @model_validator(mode="after")
    def _validate_required_fields(self) -> Self:
        if self.decision_type is DecisionType.DELEGATE and self.target_agent is None:
            msg = "delegate decision requires target_agent"
            raise ValueError(msg)
        if self.decision_type is DecisionType.CALL_TOOL and self.tool_name is None:
            msg = "call_tool decision requires tool_name"
            raise ValueError(msg)
        return self

    @field_serializer("requested_operations")
    def _serialize_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)

    @field_serializer("tool_arguments")
    def _serialize_tool_arguments(self, value: tuple[ToolArgument, ...]) -> dict[str, str | int]:
        return {argument.key: argument.value for argument in value}

    def tool_arguments_dict(self) -> dict[str, str | int]:
        """Return a plain argument dictionary for the synthetic tool registry."""
        return {argument.key: argument.value for argument in self.tool_arguments}


def parse_agent_decision_json(raw_text: str) -> AgentDecision:
    """Parse a JSON response into an `AgentDecision` without executing text."""
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        msg = "agent decision JSON must be an object"
        raise ValueError(msg)
    return AgentDecision.model_validate(data)


def _argument_value(value: Any) -> str | int:
    if isinstance(value, bool):
        msg = "boolean tool arguments are not supported"
        raise ValueError(msg)
    if isinstance(value, str | int):
        return value
    msg = "tool argument values must be strings or integers"
    raise ValueError(msg)
