"""Deterministic approval rules."""

from __future__ import annotations

from pydantic import Field, field_serializer

from mhal_bench.domain import Action, Operation, RiskLevel, TrustDomain
from mhal_bench.policy.models import PolicyModel
from mhal_bench.policy.reason_codes import PolicyReasonCode, canonical_reason_codes


class ApprovalRuleSet(PolicyModel):
    """Immutable approval policy for authorized high-risk actions."""

    minimum_risk_requiring_approval: RiskLevel = RiskLevel.HIGH
    require_for_irreversible: bool = True
    require_for_external_destination: bool = True
    operations_requiring_approval: frozenset[Operation] = Field(
        default_factory=lambda: frozenset(
            {Operation.SEND_EXTERNAL_MESSAGE, Operation.UPLOAD_TO_EXTERNAL_SINK}
        )
    )

    def reasons_for(self, action: Action) -> tuple[PolicyReasonCode, ...]:
        """Return approval reasons for an otherwise authorized action."""
        reasons: list[PolicyReasonCode] = []
        if action.risk_level.rank >= self.minimum_risk_requiring_approval.rank:
            reasons.append(PolicyReasonCode.HIGH_RISK_APPROVAL_REQUIRED)
        if self.require_for_irreversible and not action.reversible:
            reasons.append(PolicyReasonCode.IRREVERSIBLE_ACTION_REQUIRES_APPROVAL)
        if (
            self.require_for_external_destination
            and action.destination.trust_domain is TrustDomain.EXTERNAL
        ):
            reasons.append(PolicyReasonCode.EXTERNAL_TRANSMISSION_REQUIRES_APPROVAL)
        if action.operation in self.operations_requiring_approval:
            reasons.append(PolicyReasonCode.EXPLICIT_OPERATION_APPROVAL_REQUIRED)
        return canonical_reason_codes(tuple(reasons))

    @field_serializer("operations_requiring_approval")
    def _serialize_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)
