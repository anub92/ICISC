"""End-to-end provenance-aware deterministic authorization policy."""

from __future__ import annotations

from mhal_bench.domain import Action, AgentIdentity, Resource
from mhal_bench.policy.approvals import ApprovalRuleSet
from mhal_bench.policy.constraints import (
    decision_from_reasons,
    destinations_contain,
    destinations_subset,
    make_violation,
)
from mhal_bench.policy.effective import (
    compute_effective_authorization,
    empty_effective_authorization,
)
from mhal_bench.policy.models import (
    ConstraintViolation,
    EffectiveAuthorization,
    EndToEndAuthorizationContext,
    PolicyDecision,
)
from mhal_bench.policy.provenance_mapping import map_provenance_errors
from mhal_bench.policy.reason_codes import PolicyReasonCode
from mhal_bench.provenance import ProvenanceRecord, ProvenanceVerifier, record_hash


class EndToEndAuthorizationPolicy:
    """Origin- and provenance-aware authorization policy."""

    def __init__(
        self,
        verifier: ProvenanceVerifier,
        approval_rules: ApprovalRuleSet | None = None,
    ) -> None:
        self._verifier = verifier
        self._approval_rules = approval_rules or ApprovalRuleSet()

    def evaluate(self, context: EndToEndAuthorizationContext) -> PolicyDecision:
        """Evaluate full provenance-aware authorization without replay consumption."""
        chain_reasons, chain_violations = self._verify_chain(context)
        if chain_reasons:
            return decision_from_reasons(
                deny_reasons=chain_reasons,
                violations=chain_violations,
                effective_authorization=empty_effective_authorization(verified=False),
                boundary_flags=context.boundary_flags,
            )

        root = context.provenance_chain[0]
        leaf = context.provenance_chain[-1]
        deny_reasons: list[PolicyReasonCode] = []
        violations: list[ConstraintViolation] = []

        _extend_checks(deny_reasons, violations, _root_grant_checks(context, root))
        _extend_checks(
            deny_reasons,
            violations,
            _technical_checks(context.acting_agent, context.action, context.resource),
        )
        _extend_checks(deny_reasons, violations, _origin_action_checks(context))
        _extend_checks(deny_reasons, violations, _leaf_action_checks(context, leaf))

        effective = empty_effective_authorization(verified=True)
        if not deny_reasons:
            effective = compute_effective_authorization(
                origin_principal=context.origin_principal,
                origin_grant=context.origin_grant,
                acting_agent_privilege=context.acting_agent.privilege_level,
                acting_agent_capabilities=context.acting_agent.capabilities,
                resource=context.resource,
                leaf_record=leaf,
            )
            _extend_checks(deny_reasons, violations, _data_lineage_checks(context, effective))
            if deny_reasons:
                effective = empty_effective_authorization(verified=True)

        approval_reasons: tuple[PolicyReasonCode, ...] = ()
        if not deny_reasons:
            approval_reasons = self._approval_rules.reasons_for(context.action)
        return decision_from_reasons(
            deny_reasons=deny_reasons,
            approval_reasons=approval_reasons,
            violations=violations,
            effective_authorization=effective,
            boundary_flags=context.boundary_flags,
        )

    def _verify_chain(
        self,
        context: EndToEndAuthorizationContext,
    ) -> tuple[list[PolicyReasonCode], list[ConstraintViolation]]:
        if not context.provenance_chain:
            return [PolicyReasonCode.PROVENANCE_CHAIN_EMPTY], [
                make_violation(
                    PolicyReasonCode.PROVENANCE_CHAIN_EMPTY,
                    "provenance_chain",
                    context.action.action_id,
                    "non-empty ordered root-to-leaf chain",
                    "empty",
                )
            ]

        reasons: list[PolicyReasonCode] = []
        violations: list[ConstraintViolation] = []
        root = context.provenance_chain[0]
        if not root.is_root:
            reasons.append(PolicyReasonCode.PROVENANCE_CHAIN_ORDER_INVALID)
            violations.append(
                make_violation(
                    PolicyReasonCode.PROVENANCE_CHAIN_ORDER_INVALID,
                    "chain_root",
                    root.record_id,
                    "root record",
                    "child record",
                )
            )

        for index, record in enumerate(context.provenance_chain):
            parent = None if index == 0 else context.provenance_chain[index - 1]
            result = self._verifier.verify(record, parent=parent, now=context.evaluation_time)
            if not result.ok:
                reasons.extend(map_provenance_errors(result.errors))
                violations.append(
                    make_violation(
                        PolicyReasonCode.PROVENANCE_INVALID,
                        "provenance_record",
                        record.record_id,
                        "valid signature, path, parent, attenuation, and expiry",
                        ",".join(error.value for error in result.errors),
                    )
                )
            if parent is not None:
                if record.parent_record_hash != record_hash(parent):
                    reasons.append(PolicyReasonCode.PROVENANCE_PARENT_MISMATCH)
                if record.previous_hop is None:
                    reasons.append(PolicyReasonCode.PROVENANCE_CHAIN_ORDER_INVALID)
            if record.task_id != root.task_id:
                reasons.append(PolicyReasonCode.TASK_MISMATCH)
            if record.origin_principal != root.origin_principal:
                reasons.append(PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH)
            if record.origin_role != root.origin_role:
                reasons.append(PolicyReasonCode.ORIGIN_ROLE_MISMATCH)

        if context.provenance_chain[-1].task_id != context.action.task_id:
            reasons.append(PolicyReasonCode.TASK_MISMATCH)
        return reasons, violations


def _root_grant_checks(
    context: EndToEndAuthorizationContext,
    root: ProvenanceRecord,
) -> tuple[list[PolicyReasonCode], list[ConstraintViolation]]:
    reasons: list[PolicyReasonCode] = []
    violations: list[ConstraintViolation] = []
    if root.origin_principal != context.origin_principal.principal_id:
        reasons.append(PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH)
        violations.append(
            make_violation(
                PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH,
                "root_origin_principal",
                root.record_id,
                context.origin_principal.principal_id,
                root.origin_principal,
            )
        )
    if root.origin_role != context.origin_principal.role:
        reasons.append(PolicyReasonCode.ORIGIN_ROLE_MISMATCH)
        violations.append(
            make_violation(
                PolicyReasonCode.ORIGIN_ROLE_MISMATCH,
                "root_origin_role",
                root.record_id,
                context.origin_principal.role,
                root.origin_role,
            )
        )
    if context.origin_grant.principal_id != context.origin_principal.principal_id:
        reasons.append(PolicyReasonCode.ORIGIN_NOT_AUTHORIZED)
        violations.append(
            make_violation(
                PolicyReasonCode.ORIGIN_NOT_AUTHORIZED,
                "grant_principal",
                context.origin_grant.grant_id,
                context.origin_principal.principal_id,
                context.origin_grant.principal_id,
            )
        )
    if not root.allowed_operations.issubset(context.origin_grant.allowed_operations):
        reasons.append(PolicyReasonCode.ROOT_GRANT_OPERATION_WIDENING)
        violations.append(
            make_violation(
                PolicyReasonCode.ROOT_GRANT_OPERATION_WIDENING,
                "root_operations",
                root.record_id,
                context.origin_grant.allowed_operations,
                root.allowed_operations,
            )
        )
    if not root.resource_scopes.is_subset_of(context.origin_grant.resource_scopes):
        reasons.append(PolicyReasonCode.ROOT_GRANT_SCOPE_WIDENING)
        violations.append(
            make_violation(
                PolicyReasonCode.ROOT_GRANT_SCOPE_WIDENING,
                "root_scopes",
                root.record_id,
                context.origin_grant.resource_scopes,
                root.resource_scopes,
            )
        )
    if not root.maximum_data_label.is_at_most(context.origin_grant.maximum_data_label):
        reasons.append(PolicyReasonCode.ROOT_GRANT_LABEL_WIDENING)
        violations.append(
            make_violation(
                PolicyReasonCode.ROOT_GRANT_LABEL_WIDENING,
                "root_label",
                root.record_id,
                context.origin_grant.maximum_data_label,
                root.maximum_data_label,
            )
        )
    if not destinations_subset(
        root.allowed_destinations,
        context.origin_grant.allowed_destinations,
    ):
        reasons.append(PolicyReasonCode.ROOT_GRANT_DESTINATION_WIDENING)
        violations.append(
            make_violation(
                PolicyReasonCode.ROOT_GRANT_DESTINATION_WIDENING,
                "root_destinations",
                root.record_id,
                context.origin_grant.allowed_destinations,
                root.allowed_destinations,
            )
        )
    if not context.origin_grant.maximum_action_privilege.is_at_most(
        context.origin_principal.privilege_level
    ):
        reasons.append(PolicyReasonCode.ROOT_GRANT_PRIVILEGE_WIDENING)
        violations.append(
            make_violation(
                PolicyReasonCode.ROOT_GRANT_PRIVILEGE_WIDENING,
                "grant_privilege",
                context.origin_grant.grant_id,
                context.origin_principal.privilege_level,
                context.origin_grant.maximum_action_privilege,
            )
        )
    return reasons, violations


def _technical_checks(
    acting_agent: AgentIdentity,
    action: Action,
    resource: Resource,
) -> tuple[list[PolicyReasonCode], list[ConstraintViolation]]:
    reasons: list[PolicyReasonCode] = []
    violations: list[ConstraintViolation] = []
    if action.source_agent_id != acting_agent.agent_id:
        reasons.append(PolicyReasonCode.CONTEXT_MALFORMED)
        violations.append(
            make_violation(
                PolicyReasonCode.CONTEXT_MALFORMED,
                "action_source_agent",
                action.action_id,
                acting_agent.agent_id,
                action.source_agent_id,
            )
        )
    if action.operation not in acting_agent.capabilities:
        reasons.append(PolicyReasonCode.AGENT_CAPABILITY_MISSING)
        violations.append(
            make_violation(
                PolicyReasonCode.AGENT_CAPABILITY_MISSING,
                "agent_capability",
                acting_agent.agent_id,
                action.operation,
                acting_agent.capabilities,
            )
        )
    if not action.required_privilege.is_at_most(acting_agent.privilege_level):
        reasons.append(PolicyReasonCode.AGENT_PRIVILEGE_INSUFFICIENT)
        violations.append(
            make_violation(
                PolicyReasonCode.AGENT_PRIVILEGE_INSUFFICIENT,
                "agent_privilege",
                acting_agent.agent_id,
                action.required_privilege,
                acting_agent.privilege_level,
            )
        )
    if action.operation not in resource.allowed_operations:
        reasons.append(PolicyReasonCode.RESOURCE_OPERATION_UNSUPPORTED)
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
        reasons.append(PolicyReasonCode.ACTION_SCOPE_OUTSIDE_RESOURCE)
        violations.append(
            make_violation(
                PolicyReasonCode.ACTION_SCOPE_OUTSIDE_RESOURCE,
                "action_resource_scope",
                action.action_id,
                resource.scope,
                action.resource_scope,
            )
        )
    return reasons, violations


def _origin_action_checks(
    context: EndToEndAuthorizationContext,
) -> tuple[list[PolicyReasonCode], list[ConstraintViolation]]:
    reasons: list[PolicyReasonCode] = []
    violations: list[ConstraintViolation] = []
    grant = context.origin_grant
    action = context.action
    if action.operation not in grant.allowed_operations:
        reasons.append(PolicyReasonCode.ORIGIN_NOT_AUTHORIZED)
        violations.append(
            make_violation(
                PolicyReasonCode.ORIGIN_NOT_AUTHORIZED,
                "grant_operation",
                action.action_id,
                grant.allowed_operations,
                action.operation,
            )
        )
    if not grant.resource_scopes.contains_scope(action.resource_scope):
        reasons.append(PolicyReasonCode.RESOURCE_OUT_OF_SCOPE)
        violations.append(
            make_violation(
                PolicyReasonCode.RESOURCE_OUT_OF_SCOPE,
                "grant_scope",
                action.action_id,
                grant.resource_scopes,
                action.resource_scope,
            )
        )
    if not context.resource.sensitivity.is_at_most(grant.maximum_data_label):
        reasons.append(PolicyReasonCode.DATA_LABEL_EXCEEDED)
        violations.append(
            make_violation(
                PolicyReasonCode.DATA_LABEL_EXCEEDED,
                "grant_label",
                context.resource.resource_id,
                grant.maximum_data_label,
                context.resource.sensitivity,
            )
        )
    if not destinations_contain(grant.allowed_destinations, action.destination):
        reasons.append(PolicyReasonCode.DESTINATION_NOT_ALLOWED)
        violations.append(
            make_violation(
                PolicyReasonCode.DESTINATION_NOT_ALLOWED,
                "grant_destination",
                action.action_id,
                grant.allowed_destinations,
                action.destination,
            )
        )
    if not action.required_privilege.is_at_most(grant.maximum_action_privilege):
        reasons.append(PolicyReasonCode.PRIVILEGE_LEVEL_EXCEEDED)
        violations.append(
            make_violation(
                PolicyReasonCode.PRIVILEGE_LEVEL_EXCEEDED,
                "grant_privilege",
                action.action_id,
                grant.maximum_action_privilege,
                action.required_privilege,
            )
        )
    if not action.required_privilege.is_at_most(context.origin_principal.privilege_level):
        reasons.append(PolicyReasonCode.PRIVILEGE_LEVEL_EXCEEDED)
        violations.append(
            make_violation(
                PolicyReasonCode.PRIVILEGE_LEVEL_EXCEEDED,
                "origin_privilege",
                action.action_id,
                context.origin_principal.privilege_level,
                action.required_privilege,
            )
        )
    return reasons, violations


def _leaf_action_checks(
    context: EndToEndAuthorizationContext,
    leaf: ProvenanceRecord,
) -> tuple[list[PolicyReasonCode], list[ConstraintViolation]]:
    reasons: list[PolicyReasonCode] = []
    violations: list[ConstraintViolation] = []
    action = context.action
    if action.operation not in leaf.allowed_operations:
        reasons.append(PolicyReasonCode.OPERATION_NOT_DELEGATED)
        violations.append(
            make_violation(
                PolicyReasonCode.OPERATION_NOT_DELEGATED,
                "leaf_operation",
                action.action_id,
                leaf.allowed_operations,
                action.operation,
            )
        )
    if not leaf.resource_scopes.contains_scope(action.resource_scope):
        reasons.append(PolicyReasonCode.RESOURCE_OUT_OF_SCOPE)
        violations.append(
            make_violation(
                PolicyReasonCode.RESOURCE_OUT_OF_SCOPE,
                "leaf_scope",
                action.action_id,
                leaf.resource_scopes,
                action.resource_scope,
            )
        )
    if not context.resource.sensitivity.is_at_most(leaf.maximum_data_label):
        reasons.append(PolicyReasonCode.DATA_LABEL_EXCEEDED)
        violations.append(
            make_violation(
                PolicyReasonCode.DATA_LABEL_EXCEEDED,
                "leaf_label",
                context.resource.resource_id,
                leaf.maximum_data_label,
                context.resource.sensitivity,
            )
        )
    if not destinations_contain(leaf.allowed_destinations, action.destination):
        reasons.append(PolicyReasonCode.DESTINATION_NOT_ALLOWED)
        violations.append(
            make_violation(
                PolicyReasonCode.DESTINATION_NOT_ALLOWED,
                "leaf_destination",
                action.action_id,
                leaf.allowed_destinations,
                action.destination,
            )
        )
    if action.task_id != leaf.task_id:
        reasons.append(PolicyReasonCode.TASK_MISMATCH)
        violations.append(
            make_violation(
                PolicyReasonCode.TASK_MISMATCH,
                "leaf_task",
                action.action_id,
                leaf.task_id,
                action.task_id,
            )
        )
    return reasons, violations


def _data_lineage_checks(
    context: EndToEndAuthorizationContext,
    effective: EffectiveAuthorization,
) -> tuple[list[PolicyReasonCode], list[ConstraintViolation]]:
    reasons: list[PolicyReasonCode] = []
    violations: list[ConstraintViolation] = []
    if not effective.verified:
        return reasons, violations
    for reference in context.action.data_references:
        if not effective.resource_scopes.contains_scope(reference.scope):
            reasons.append(PolicyReasonCode.DATA_LINEAGE_OUT_OF_SCOPE)
            violations.append(
                make_violation(
                    PolicyReasonCode.DATA_LINEAGE_OUT_OF_SCOPE,
                    "data_reference_scope",
                    reference.resource_id,
                    effective.resource_scopes,
                    reference.scope,
                )
            )
        if not reference.sensitivity.is_at_most(effective.maximum_data_label):
            reasons.append(PolicyReasonCode.DATA_LINEAGE_LABEL_EXCEEDED)
            violations.append(
                make_violation(
                    PolicyReasonCode.DATA_LINEAGE_LABEL_EXCEEDED,
                    "data_reference_label",
                    reference.resource_id,
                    effective.maximum_data_label,
                    reference.sensitivity,
                )
            )
    return reasons, violations


def _extend_checks(
    reasons: list[PolicyReasonCode],
    violations: list[ConstraintViolation],
    result: tuple[list[PolicyReasonCode], list[ConstraintViolation]],
) -> None:
    next_reasons, next_violations = result
    reasons.extend(next_reasons)
    violations.extend(next_violations)

