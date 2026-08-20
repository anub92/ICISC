"""Mapping from provenance verification errors to policy reason codes."""

from __future__ import annotations

from mhal_bench.policy.reason_codes import PolicyReasonCode, canonical_reason_codes
from mhal_bench.provenance import ProvenanceErrorCode

_INTEGRITY_ERRORS = {
    ProvenanceErrorCode.INVALID_SIGNATURE,
    ProvenanceErrorCode.INVALID_HASH_FORMAT,
    ProvenanceErrorCode.CLAIMS_HASH_MISMATCH,
    ProvenanceErrorCode.PATH_HASH_MISMATCH,
    ProvenanceErrorCode.PARENT_RECORD_HASH_MISMATCH,
    ProvenanceErrorCode.MALFORMED_RECORD,
}

_MAPPING: dict[ProvenanceErrorCode, tuple[PolicyReasonCode, ...]] = {
    ProvenanceErrorCode.INVALID_SIGNATURE: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.INTEGRITY_FAILURE,
    ),
    ProvenanceErrorCode.INVALID_HASH_FORMAT: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.INTEGRITY_FAILURE,
    ),
    ProvenanceErrorCode.CLAIMS_HASH_MISMATCH: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.INTEGRITY_FAILURE,
    ),
    ProvenanceErrorCode.PATH_HASH_MISMATCH: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.INTEGRITY_FAILURE,
    ),
    ProvenanceErrorCode.PARENT_RECORD_HASH_MISMATCH: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.PROVENANCE_PARENT_MISMATCH,
        PolicyReasonCode.INTEGRITY_FAILURE,
    ),
    ProvenanceErrorCode.MALFORMED_RECORD: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.INTEGRITY_FAILURE,
    ),
    ProvenanceErrorCode.EXPIRED_RECORD: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.EXPIRED_PROVENANCE,
    ),
    ProvenanceErrorCode.DELEGATION_DEPTH_EXHAUSTED: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.DELEGATION_DEPTH_EXCEEDED,
    ),
    ProvenanceErrorCode.DELEGATION_DEPTH_WIDENING: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.DELEGATION_DEPTH_EXCEEDED,
    ),
    ProvenanceErrorCode.ORIGIN_MISMATCH: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH,
    ),
    ProvenanceErrorCode.ROLE_MISMATCH: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.ORIGIN_ROLE_MISMATCH,
    ),
    ProvenanceErrorCode.TASK_MISMATCH: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.TASK_MISMATCH,
    ),
    ProvenanceErrorCode.REPLAY_DETECTED: (PolicyReasonCode.REPLAY_DETECTED,),
    ProvenanceErrorCode.OPERATION_WIDENING: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.OPERATION_NOT_DELEGATED,
    ),
    ProvenanceErrorCode.RESOURCE_SCOPE_WIDENING: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.RESOURCE_OUT_OF_SCOPE,
    ),
    ProvenanceErrorCode.DATA_LABEL_WIDENING: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.DATA_LABEL_EXCEEDED,
    ),
    ProvenanceErrorCode.DESTINATION_WIDENING: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.DESTINATION_NOT_ALLOWED,
    ),
    ProvenanceErrorCode.INVALID_TIME_RANGE: (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.CONTEXT_MALFORMED,
    ),
}


def map_provenance_error(error: ProvenanceErrorCode | object) -> tuple[PolicyReasonCode, ...]:
    """Map one provenance error to policy reason codes, safe-denying unknown errors."""
    if isinstance(error, ProvenanceErrorCode):
        return _MAPPING.get(error, (PolicyReasonCode.PROVENANCE_INVALID,))
    return (PolicyReasonCode.PROVENANCE_INVALID,)


def map_provenance_errors(
    errors: tuple[ProvenanceErrorCode, ...] | tuple[object, ...],
) -> tuple[PolicyReasonCode, ...]:
    """Map multiple provenance errors to stable policy reasons."""
    reasons: list[PolicyReasonCode] = []
    for error in errors:
        reasons.extend(map_provenance_error(error))
    if errors and not reasons:
        reasons.append(PolicyReasonCode.PROVENANCE_INVALID)
    return canonical_reason_codes(tuple(reasons))


def is_integrity_error(error: ProvenanceErrorCode) -> bool:
    """Return true when an error reflects cryptographic or path integrity failure."""
    return error in _INTEGRITY_ERRORS
