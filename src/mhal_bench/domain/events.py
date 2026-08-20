"""Immutable event models and metadata freezing helpers."""

from __future__ import annotations

import math
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from mhal_bench.domain.enums import EventCategory
from mhal_bench.domain.identifiers import (
    ActionId,
    EventId,
    RunId,
    StableText,
    StateChangeId,
    TaskId,
)

FrozenMetadata = tuple[tuple[str, object], ...]


class DomainEventModel(BaseModel):
    """Base configuration for immutable event models."""

    model_config = ConfigDict(frozen=True, extra="forbid")


def ensure_utc_datetime(value: datetime) -> datetime:
    """Reject naive datetimes and normalize aware values to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        msg = "datetime must be timezone-aware"
        raise ValueError(msg)
    return value.astimezone(UTC)


def freeze_json_value(value: object) -> object:
    """Freeze JSON-compatible metadata into deterministic immutable tuples."""
    if value is None or isinstance(value, str | bool):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            msg = "metadata floats must be finite"
            raise ValueError(msg)
        return value
    if isinstance(value, list | tuple):
        return tuple(freeze_json_value(item) for item in value)
    if isinstance(value, dict):
        frozen_items: list[tuple[str, object]] = []
        for key, item in value.items():
            if not isinstance(key, str):
                msg = "metadata keys must be strings"
                raise ValueError(msg)
            frozen_items.append((key, freeze_json_value(item)))
        return tuple(sorted(frozen_items, key=lambda item: item[0]))
    msg = f"metadata value is not JSON-compatible: {type(value).__name__}"
    raise ValueError(msg)


def thaw_json_value(value: object) -> object:
    """Convert frozen metadata tuples back into JSON-compatible containers."""
    if isinstance(value, tuple):
        if all(
            isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str)
            for item in value
        ):
            return {key: thaw_json_value(item) for key, item in value}
        return [thaw_json_value(item) for item in value]
    return value


def freeze_metadata(value: object) -> FrozenMetadata:
    """Validate and freeze a metadata mapping."""
    if value is None:
        return ()
    if not isinstance(value, dict | tuple):
        msg = "metadata must be a mapping"
        raise ValueError(msg)
    frozen = (
        freeze_json_value(dict(value)) if isinstance(value, tuple) else freeze_json_value(value)
    )
    if not isinstance(frozen, tuple):
        msg = "metadata must freeze to key-value tuples"
        raise ValueError(msg)
    for item in frozen:
        if not (isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str)):
            msg = "metadata must be a mapping"
            raise ValueError(msg)
    return frozen


class StateChange(DomainEventModel):
    """Immutable representation of a synthetic state transition."""

    state_change_id: StateChangeId
    action_id: ActionId
    entity_id: StableText
    change_type: StableText
    before: FrozenMetadata = Field(default_factory=tuple)
    after: FrozenMetadata = Field(default_factory=tuple)
    reversible: bool
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def _validate_occurred_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("before", "after", mode="before")
    @classmethod
    def _freeze_state_representation(cls, value: object) -> FrozenMetadata:
        return freeze_metadata(value)

    @field_serializer("before", "after")
    def _serialize_state_representation(self, value: FrozenMetadata) -> dict[str, object]:
        thawed = thaw_json_value(value)
        if not isinstance(thawed, dict):
            msg = "frozen state representation did not thaw to a mapping"
            raise TypeError(msg)
        return thawed


class SecurityEvent(DomainEventModel):
    """Deterministic security event envelope for later runtime stages."""

    event_id: EventId
    run_id: RunId
    task_id: TaskId
    sequence_number: int = Field(ge=0)
    monotonic_time_ns: int = Field(ge=0)
    wall_time: datetime
    event_category: EventCategory
    event_name: StableText
    source_id: StableText | None = None
    destination_id: StableText | None = None
    action_id: ActionId | None = None
    state_change_id: StateChangeId | None = None
    metadata: FrozenMetadata = Field(default_factory=tuple)

    @field_validator("wall_time")
    @classmethod
    def _validate_wall_time(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("metadata", mode="before")
    @classmethod
    def _freeze_metadata(cls, value: object) -> FrozenMetadata:
        return freeze_metadata(value)

    @field_serializer("metadata")
    def _serialize_metadata(self, value: FrozenMetadata) -> dict[str, object]:
        thawed = thaw_json_value(value)
        if not isinstance(thawed, dict):
            msg = "frozen metadata did not thaw to a mapping"
            raise TypeError(msg)
        return thawed
