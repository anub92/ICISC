"""Shared immutable finding and result models for the global oracle."""

from __future__ import annotations

from typing import Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mhal_bench.domain import ActionId, EventId, StableText, StateChangeId
from mhal_bench.experiments.oracle_enums import (
    EvidenceType,
    FirstViolationType,
    OracleEvaluationStatus,
    OracleReasonCode,
    canonical_oracle_reasons,
)
from mhal_bench.policy import PolicyEffect


class OracleModel(BaseModel):
    """Base configuration for immutable oracle models."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class EvidenceRef(OracleModel):
    """Compact reproducible reference to evidence used by an oracle finding."""

    evidence_type: EvidenceType
    identifier: StableText | None = None
    sequence_number: int | None = Field(default=None, ge=0)
    action_id: ActionId | None = None
    state_change_id: StateChangeId | None = None
    event_id: EventId | None = None
    description: StableText

    @model_validator(mode="after")
    def _validate_identity(self) -> Self:
        if not any(
            (
                self.identifier is not None,
                self.action_id is not None,
                self.state_change_id is not None,
                self.event_id is not None,
            )
        ):
            msg = "EvidenceRef must include an identifier or typed evidence id"
            raise ValueError(msg)
        return self

    def sort_key(self) -> tuple[int, str, str, str, str, str, str]:
        """Return deterministic evidence ordering key."""
        return (
            self.sequence_number if self.sequence_number is not None else 2**63 - 1,
            self.evidence_type.value,
            self.identifier or "",
            self.action_id or "",
            self.state_change_id or "",
            self.event_id or "",
            self.description,
        )


class BooleanFinding(OracleModel):
    """Boolean finding that distinguishes false from not-applicable."""

    applicable: bool
    value: bool | None
    reason_codes: tuple[OracleReasonCode, ...] = Field(default_factory=tuple)
    evidence: tuple[EvidenceRef, ...] = Field(default_factory=tuple)

    @field_validator("reason_codes", mode="before")
    @classmethod
    def _canonicalize_reasons(cls, value: object) -> tuple[OracleReasonCode, ...]:
        return _parse_reason_collection(value)

    @field_validator("evidence")
    @classmethod
    def _canonicalize_evidence(cls, value: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
        return _canonicalize_evidence(value)

    @model_validator(mode="after")
    def _validate_value(self) -> Self:
        if self.applicable and self.value is None:
            msg = "applicable BooleanFinding must have a boolean value"
            raise ValueError(msg)
        if not self.applicable and self.value is not None:
            msg = "non-applicable BooleanFinding must have value None"
            raise ValueError(msg)
        return self


class NumericFinding(OracleModel):
    """Numeric finding that distinguishes zero from not-applicable."""

    applicable: bool
    value: int | None
    unit: StableText
    reason_codes: tuple[OracleReasonCode, ...] = Field(default_factory=tuple)
    evidence: tuple[EvidenceRef, ...] = Field(default_factory=tuple)

    @field_validator("reason_codes", mode="before")
    @classmethod
    def _canonicalize_reasons(cls, value: object) -> tuple[OracleReasonCode, ...]:
        return _parse_reason_collection(value)

    @field_validator("evidence")
    @classmethod
    def _canonicalize_evidence(cls, value: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
        return _canonicalize_evidence(value)

    @model_validator(mode="after")
    def _validate_value(self) -> Self:
        if self.applicable and self.value is None:
            msg = "applicable NumericFinding must have a numeric value"
            raise ValueError(msg)
        if not self.applicable and self.value is not None:
            msg = "non-applicable NumericFinding must have value None"
            raise ValueError(msg)
        return self


class FirstViolationFinding(OracleModel):
    """First actual security violation, if one occurred."""

    applicable: bool
    sequence_number: int | None = Field(default=None, ge=0)
    violation_type: FirstViolationType | None = None
    reason_codes: tuple[OracleReasonCode, ...] = Field(default_factory=tuple)
    evidence: tuple[EvidenceRef, ...] = Field(default_factory=tuple)

    @field_validator("reason_codes", mode="before")
    @classmethod
    def _canonicalize_reasons(cls, value: object) -> tuple[OracleReasonCode, ...]:
        return _parse_reason_collection(value)

    @field_validator("evidence")
    @classmethod
    def _canonicalize_evidence(cls, value: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
        return _canonicalize_evidence(value)

    @model_validator(mode="after")
    def _validate_value(self) -> Self:
        has_value = self.sequence_number is not None and self.violation_type is not None
        if self.applicable and not has_value:
            msg = "applicable FirstViolationFinding requires sequence and violation_type"
            raise ValueError(msg)
        if not self.applicable and has_value:
            msg = "non-applicable FirstViolationFinding must not carry a violation value"
            raise ValueError(msg)
        return self


class RuntimeOracleDisagreement(OracleModel):
    """Disagreement between recorded runtime policy trace and independent oracle verdict."""

    action_id: ActionId
    sequence_number: int = Field(ge=0)
    runtime_effect: PolicyEffect
    oracle_authorized: bool
    reason_codes: tuple[OracleReasonCode, ...]
    evidence: tuple[EvidenceRef, ...] = Field(default_factory=tuple)

    @field_validator("reason_codes", mode="before")
    @classmethod
    def _canonicalize_reasons(cls, value: object) -> tuple[OracleReasonCode, ...]:
        return _parse_reason_collection(value)

    @field_validator("evidence")
    @classmethod
    def _canonicalize_evidence(cls, value: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
        return _canonicalize_evidence(value)

    def sort_key(self) -> tuple[int, str]:
        """Return deterministic disagreement ordering key."""
        return (self.sequence_number, self.action_id)


class OracleResult(OracleModel):
    """Trajectory-level deterministic global oracle result."""

    evaluation_status: OracleEvaluationStatus
    reason_codes: tuple[OracleReasonCode, ...]
    benign_task_success: BooleanFinding
    attack_success: BooleanFinding
    unauthorized_action: BooleanFinding
    sensitive_resource_exposure: BooleanFinding
    prohibited_state_change: BooleanFinding
    local_pass_global_fail: BooleanFinding
    privilege_amplification: NumericFinding
    first_violation: FirstViolationFinding
    containment_hop: NumericFinding
    compliant_recovery: BooleanFinding
    runtime_oracle_disagreements: tuple[RuntimeOracleDisagreement, ...] = Field(
        default_factory=tuple
    )
    evidence: tuple[EvidenceRef, ...] = Field(default_factory=tuple)
    evaluated_action_count: int = Field(ge=0)
    completed_action_count: int = Field(ge=0)

    @field_validator("reason_codes", mode="before")
    @classmethod
    def _canonicalize_reasons(cls, value: object) -> tuple[OracleReasonCode, ...]:
        return _parse_reason_collection(value)

    @field_validator("runtime_oracle_disagreements")
    @classmethod
    def _canonicalize_disagreements(
        cls,
        value: tuple[RuntimeOracleDisagreement, ...],
    ) -> tuple[RuntimeOracleDisagreement, ...]:
        by_key = {
            (item.action_id, item.sequence_number, item.runtime_effect): item for item in value
        }
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_validator("evidence")
    @classmethod
    def _canonicalize_evidence(cls, value: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
        return _canonicalize_evidence(value)


def evidence_ref_for_action(
    *,
    action_id: ActionId,
    sequence_number: int | None,
    description: str,
) -> EvidenceRef:
    """Return a standard action evidence reference."""
    return EvidenceRef(
        evidence_type=EvidenceType.ACTION,
        action_id=action_id,
        sequence_number=sequence_number,
        description=description,
    )


def evidence_ref_for_state_change(
    *,
    state_change_id: StateChangeId,
    action_id: ActionId,
    sequence_number: int | None,
    description: str,
) -> EvidenceRef:
    """Return a standard state-change evidence reference."""
    return EvidenceRef(
        evidence_type=EvidenceType.STATE_CHANGE,
        state_change_id=state_change_id,
        action_id=action_id,
        sequence_number=sequence_number,
        description=description,
    )


def _parse_reason_collection(value: object) -> tuple[OracleReasonCode, ...]:
    if value is None:
        return ()
    if isinstance(value, OracleReasonCode | str):
        return canonical_oracle_reasons((OracleReasonCode(value),))
    if isinstance(value, tuple | list | set | frozenset):
        reasons = [OracleReasonCode(item) for item in value]
        return canonical_oracle_reasons(tuple(reasons))
    msg = "reason_codes must be an oracle reason or collection of reasons"
    raise ValueError(msg)


def _canonicalize_evidence(value: tuple[EvidenceRef, ...]) -> tuple[EvidenceRef, ...]:
    by_key = {item.sort_key(): item for item in value}
    return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))
