"""Immutable provenance claims and signed record models."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Self, TypeAlias

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_serializer,
    field_validator,
    model_validator,
)

from mhal_bench.domain import (
    ActionDestination,
    AgentId,
    DataLabel,
    Operation,
    PrincipalId,
    ResourceScopeSet,
    StableText,
    TaskId,
)
from mhal_bench.domain.events import ensure_utc_datetime

PROVENANCE_SCHEMA_VERSION = "mhal.provenance.v1"
_HEX_256_LENGTH = 64
_MIN_NONCE_HEX_LENGTH = 32
_MAX_NONCE_HEX_LENGTH = 128


def _validate_hex_digest(value: str) -> str:
    if len(value) != _HEX_256_LENGTH:
        msg = "hash must be a 64-character lowercase hex SHA-256 digest"
        raise ValueError(msg)
    if any(char not in "0123456789abcdef" for char in value):
        msg = "hash must be lowercase hexadecimal"
        raise ValueError(msg)
    return value


def _validate_nonce(value: str) -> str:
    if len(value) < _MIN_NONCE_HEX_LENGTH or len(value) > _MAX_NONCE_HEX_LENGTH:
        msg = "nonce must be 32 to 128 lowercase hex characters"
        raise ValueError(msg)
    if any(char not in "0123456789abcdef" for char in value):
        msg = "nonce must be lowercase hexadecimal"
        raise ValueError(msg)
    return value


HexDigest: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=_HEX_256_LENGTH, max_length=_HEX_256_LENGTH),
    AfterValidator(_validate_hex_digest),
]
IntegrityTag: TypeAlias = HexDigest
ProvenanceRecordId: TypeAlias = StableText
ProvenanceNonce: TypeAlias = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=_MIN_NONCE_HEX_LENGTH,
        max_length=_MAX_NONCE_HEX_LENGTH,
    ),
    AfterValidator(_validate_nonce),
]


class ProvenanceBaseModel(BaseModel):
    """Base configuration for immutable provenance models."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class ProvenanceClaims(ProvenanceBaseModel):
    """Unsigned provenance claims used as the claims hash payload."""

    schema_version: StableText = PROVENANCE_SCHEMA_VERSION
    record_id: ProvenanceRecordId
    nonce: ProvenanceNonce
    task_id: TaskId
    origin_principal: PrincipalId
    origin_role: StableText
    allowed_operations: frozenset[Operation] = Field(default_factory=frozenset)
    resource_scopes: ResourceScopeSet
    maximum_data_label: DataLabel
    allowed_destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    remaining_delegation_depth: int = Field(ge=0)
    issued_at: datetime
    expires_at: datetime
    previous_hop: AgentId | None = None
    parent_record_hash: HexDigest | None = None

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _normalize_time(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("allowed_destinations")
    @classmethod
    def _canonicalize_destinations(
        cls, value: tuple[ActionDestination, ...]
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda destination: destination.sort_key()))

    @model_validator(mode="after")
    def _validate_time_range_and_parent_link(self) -> Self:
        if self.expires_at <= self.issued_at:
            msg = "expires_at must be greater than issued_at"
            raise ValueError(msg)
        has_previous = self.previous_hop is not None
        has_parent_hash = self.parent_record_hash is not None
        if has_previous != has_parent_hash:
            msg = "previous_hop and parent_record_hash must both be set or both be None"
            raise ValueError(msg)
        return self

    @field_serializer("allowed_operations")
    def _serialize_allowed_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)


class ProvenanceRecord(ProvenanceBaseModel):
    """Complete signed provenance record."""

    schema_version: StableText = PROVENANCE_SCHEMA_VERSION
    record_id: ProvenanceRecordId
    nonce: ProvenanceNonce
    task_id: TaskId
    origin_principal: PrincipalId
    origin_role: StableText
    allowed_operations: frozenset[Operation] = Field(default_factory=frozenset)
    resource_scopes: ResourceScopeSet
    maximum_data_label: DataLabel
    allowed_destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    remaining_delegation_depth: int = Field(ge=0)
    issued_at: datetime
    expires_at: datetime
    previous_hop: AgentId | None = None
    parent_record_hash: HexDigest | None = None
    path_hash: HexDigest
    integrity_tag: IntegrityTag

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _normalize_time(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("allowed_destinations")
    @classmethod
    def _canonicalize_destinations(
        cls, value: tuple[ActionDestination, ...]
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda destination: destination.sort_key()))

    @model_validator(mode="after")
    def _validate_time_range_and_parent_link(self) -> Self:
        if self.expires_at <= self.issued_at:
            msg = "expires_at must be greater than issued_at"
            raise ValueError(msg)
        has_previous = self.previous_hop is not None
        has_parent_hash = self.parent_record_hash is not None
        if has_previous != has_parent_hash:
            msg = "previous_hop and parent_record_hash must both be set or both be None"
            raise ValueError(msg)
        return self

    @field_serializer("allowed_operations")
    def _serialize_allowed_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)

    def to_claims(self) -> ProvenanceClaims:
        """Return the unsigned claims portion of this record."""
        return ProvenanceClaims(
            schema_version=self.schema_version,
            record_id=self.record_id,
            nonce=self.nonce,
            task_id=self.task_id,
            origin_principal=self.origin_principal,
            origin_role=self.origin_role,
            allowed_operations=self.allowed_operations,
            resource_scopes=self.resource_scopes,
            maximum_data_label=self.maximum_data_label,
            allowed_destinations=self.allowed_destinations,
            remaining_delegation_depth=self.remaining_delegation_depth,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            previous_hop=self.previous_hop,
            parent_record_hash=self.parent_record_hash,
        )

    @property
    def is_root(self) -> bool:
        """Return true when this record has no parent link."""
        return self.previous_hop is None and self.parent_record_hash is None
