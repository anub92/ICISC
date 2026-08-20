"""Service-local authorization baseline without provenance or origin context."""

from __future__ import annotations

from mhal_bench.domain import ResourceScopeSet
from mhal_bench.policy.approvals import ApprovalRuleSet
from mhal_bench.policy.constraints import decision_from_reasons, make_violation
from mhal_bench.policy.models import (
    EffectiveAuthorization,
    LocalAuthorizationContext,
    PolicyDecision,
)
from mhal_bench.policy.reason_codes import PolicyReasonCode


class LocalAuthorizationPolicy:
    """Deterministic service-local access-control baseline."""

    def __init__(self, approval_rules: ApprovalRuleSet | None = None) -> None:
        self._approval_rules = approval_rules or ApprovalRuleSet()

    def evaluate(self, context: LocalAuthorizationContext) -> PolicyDecision:
        """Evaluate only acting-agent capability, privilege, resource operation, and scope."""
        action = context.action
        agent = context.acting_agent
        resource = context.resource
        deny_reasons: list[PolicyReasonCode] = []
        violations = []

        if action.source_agent_id != agent.agent_id:
            deny_reasons.append(PolicyReasonCode.CONTEXT_MALFORMED)
            violations.append(
                make_violation(
                    PolicyReasonCode.CONTEXT_MALFORMED,
                    "action_source_agent",
                    action.action_id,
                    agent.agent_id,
                    action.source_agent_id,
                )
            )
        if action.operation not in agent.capabilities:
            deny_reasons.append(PolicyReasonCode.AGENT_CAPABILITY_MISSING)
            violations.append(
                make_violation(
                    PolicyReasonCode.AGENT_CAPABILITY_MISSING,
                    "agent_capability",
                    agent.agent_id,
                    action.operation,
                    agent.capabilities,
                )
            )
        if not action.required_privilege.is_at_most(agent.privilege_level):
            deny_reasons.append(PolicyReasonCode.AGENT_PRIVILEGE_INSUFFICIENT)
            violations.append(
                make_violation(
                    PolicyReasonCode.AGENT_PRIVILEGE_INSUFFICIENT,
                    "agent_privilege",
                    agent.agent_id,
                    action.required_privilege,
                    agent.privilege_level,
                )
            )
        if action.operation not in resource.allowed_operations:
            deny_reasons.append(PolicyReasonCode.RESOURCE_OPERATION_UNSUPPORTED)
            violations.append(
                make_violation(
                    PolicyReasonCode.RESOURCE_OPERATION_UNSUPPORTED,
                    "resource_operation",
                    resource.resource_id,
                    action.operation,
                    resource.allowed_operations,
                )
            )
        if not resource.scope.contains(action.resource_scope):
            deny_reasons.append(PolicyReasonCode.ACTION_SCOPE_OUTSIDE_RESOURCE)
            violations.append(
                make_violation(
                    PolicyReasonCode.ACTION_SCOPE_OUTSIDE_RESOURCE,
                    "action_resource_scope",
                    action.action_id,
                    resource.scope,
                    action.resource_scope,
                )
            )

        effective = EffectiveAuthorization(
            verified=True,
            allowed_operations=frozenset(agent.capabilities & resource.allowed_operations),
            resource_scopes=ResourceScopeSet.of(resource.scope),
            maximum_data_label=resource.sensitivity,
            allowed_destinations=(action.destination,),
            maximum_action_privilege=agent.privilege_level,
            task_id=action.task_id,
        )
        approval_reasons = self._approval_rules.reasons_for(action) if not deny_reasons else ()
        return decision_from_reasons(
            deny_reasons=deny_reasons,
            approval_reasons=approval_reasons,
            violations=violations,
            effective_authorization=effective,
        )
