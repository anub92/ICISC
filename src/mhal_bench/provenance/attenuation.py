"""Delegation attenuation checks for provenance records."""

from __future__ import annotations

from mhal_bench.domain import ActionDestination
from mhal_bench.provenance.errors import ProvenanceErrorCode
from mhal_bench.provenance.models import ProvenanceClaims, ProvenanceRecord


def attenuation_errors(
    parent: ProvenanceRecord,
    child: ProvenanceClaims | ProvenanceRecord,
) -> tuple[ProvenanceErrorCode, ...]:
    """Return stable error codes for parent-to-child authority widening."""
    child_claims = child.to_claims() if isinstance(child, ProvenanceRecord) else child
    errors: list[ProvenanceErrorCode] = []

    if child_claims.origin_principal != parent.origin_principal:
        errors.append(ProvenanceErrorCode.ORIGIN_MISMATCH)
    if child_claims.origin_role != parent.origin_role:
        errors.append(ProvenanceErrorCode.ROLE_MISMATCH)
    if child_claims.task_id != parent.task_id:
        errors.append(ProvenanceErrorCode.TASK_MISMATCH)
    if not child_claims.allowed_operations.issubset(parent.allowed_operations):
        errors.append(ProvenanceErrorCode.OPERATION_WIDENING)
    if not child_claims.resource_scopes.is_subset_of(parent.resource_scopes):
        errors.append(ProvenanceErrorCode.RESOURCE_SCOPE_WIDENING)
    if not child_claims.maximum_data_label.is_at_most(parent.maximum_data_label):
        errors.append(ProvenanceErrorCode.DATA_LABEL_WIDENING)
    if not _destinations_subset(child_claims.allowed_destinations, parent.allowed_destinations):
        errors.append(ProvenanceErrorCode.DESTINATION_WIDENING)
    if parent.remaining_delegation_depth == 0:
        errors.append(ProvenanceErrorCode.DELEGATION_DEPTH_EXHAUSTED)
    elif child_claims.remaining_delegation_depth > parent.remaining_delegation_depth - 1:
        errors.append(ProvenanceErrorCode.DELEGATION_DEPTH_WIDENING)
    if child_claims.issued_at < parent.issued_at:
        errors.append(ProvenanceErrorCode.INVALID_TIME_RANGE)
    if child_claims.expires_at > parent.expires_at:
        errors.append(ProvenanceErrorCode.INVALID_TIME_RANGE)
    if child_claims.expires_at <= child_claims.issued_at:
        errors.append(ProvenanceErrorCode.INVALID_TIME_RANGE)

    return tuple(dict.fromkeys(errors))


def assert_attenuated(parent: ProvenanceRecord, child: ProvenanceClaims | ProvenanceRecord) -> None:
    """Raise the first attenuation error if the child widens parent authority."""
    errors = attenuation_errors(parent, child)
    if errors:
        raise ValueError(errors[0].value)


def _destinations_subset(
    child_destinations: tuple[ActionDestination, ...],
    parent_destinations: tuple[ActionDestination, ...],
) -> bool:
    parent_keys = {destination.sort_key() for destination in parent_destinations}
    return all(destination.sort_key() in parent_keys for destination in child_destinations)
