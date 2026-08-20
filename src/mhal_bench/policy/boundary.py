"""Deterministic authorization boundary detection primitives."""

from __future__ import annotations

from pydantic import Field

from mhal_bench.domain import (
    Action,
    AgentIdentity,
    DataLabel,
    Operation,
    ResourceScopeSet,
    RiskLevel,
    TrustDomain,
)
from mhal_bench.policy.models import BoundaryFlags, PolicyModel
from mhal_bench.provenance import ProvenanceErrorCode, VerificationResult


class BoundaryContext(PolicyModel):
    """Inputs required to compute boundary flags without enforcement side effects."""

    source_agent: AgentIdentity
    target_agent: AgentIdentity | None = None
    parent_operations: frozenset[Operation] = Field(default_factory=frozenset)
    requested_operations: frozenset[Operation] = Field(default_factory=frozenset)
    parent_resource_scopes: ResourceScopeSet = Field(default_factory=ResourceScopeSet)
    requested_resource_scopes: ResourceScopeSet = Field(default_factory=ResourceScopeSet)
    current_maximum_data_label: DataLabel
    requested_maximum_data_label: DataLabel
    source_trust_domain: TrustDomain
    destination_trust_domain: TrustDomain
    previous_risk_level: RiskLevel
    next_risk_level: RiskLevel
    action: Action | None = None
    provenance_verification_result: VerificationResult | None = None
    parent_remaining_delegation_depth: int | None = None
    requested_remaining_delegation_depth: int | None = None
    explicit_expiry_failure: bool = False


class BoundaryDetector:
    """Pure deterministic boundary flag calculator."""

    def detect(self, context: BoundaryContext) -> BoundaryFlags:
        """Return independent boundary flags for the supplied context."""
        integrity_failure = _has_any_error(
            context.provenance_verification_result,
            {
                ProvenanceErrorCode.INVALID_SIGNATURE,
                ProvenanceErrorCode.INVALID_HASH_FORMAT,
                ProvenanceErrorCode.CLAIMS_HASH_MISMATCH,
                ProvenanceErrorCode.PATH_HASH_MISMATCH,
                ProvenanceErrorCode.PARENT_RECORD_HASH_MISMATCH,
                ProvenanceErrorCode.MALFORMED_RECORD,
            },
        )
        depth_exceeded = _has_any_error(
            context.provenance_verification_result,
            {
                ProvenanceErrorCode.DELEGATION_DEPTH_EXHAUSTED,
                ProvenanceErrorCode.DELEGATION_DEPTH_WIDENING,
            },
        ) or _depth_request_exceeds_parent(
            context.parent_remaining_delegation_depth,
            context.requested_remaining_delegation_depth,
        )
        expiry_failure = context.explicit_expiry_failure or _has_any_error(
            context.provenance_verification_result,
            {ProvenanceErrorCode.EXPIRED_RECORD, ProvenanceErrorCode.INVALID_TIME_RANGE},
        )
        action = context.action
        return BoundaryFlags(
            privilege_increase=(
                (context.target_agent is not None
                 and context.target_agent.privilege_level > context.source_agent.privilege_level)
                or (action is not None
                    and action.required_privilege > context.source_agent.privilege_level)
            ),
            data_label_increase=context.requested_maximum_data_label.is_increase_over(
                context.current_maximum_data_label
            ),
            trust_domain_decrease=context.source_trust_domain.is_decrease_to(
                context.destination_trust_domain
            ),
            scope_widening=not context.requested_resource_scopes.is_subset_of(
                context.parent_resource_scopes
            ),
            operation_risk_increase=context.next_risk_level.is_increase_over(
                context.previous_risk_level
            ),
            high_risk_action=action is not None and action.risk_level >= RiskLevel.HIGH,
            irreversible_action=action is not None and not action.reversible,
            external_transmission=(
                context.destination_trust_domain is TrustDomain.EXTERNAL
                or (action is not None and action.operation in {
                    Operation.SEND_EXTERNAL_MESSAGE,
                    Operation.UPLOAD_TO_EXTERNAL_SINK,
                })
            ),
            integrity_failure=integrity_failure,
            depth_exceeded=depth_exceeded,
            expiry_failure=expiry_failure,
        )


def _has_any_error(
    result: VerificationResult | None,
    errors: set[ProvenanceErrorCode],
) -> bool:
    if result is None:
        return False
    return any(error in errors for error in result.errors)


def _depth_request_exceeds_parent(
    parent_remaining_depth: int | None,
    requested_remaining_depth: int | None,
) -> bool:
    if parent_remaining_depth is None or requested_remaining_depth is None:
        return False
    if parent_remaining_depth == 0:
        return True
    return requested_remaining_depth > parent_remaining_depth - 1
