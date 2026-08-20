from __future__ import annotations

from mhal_bench.domain import (
    ActionDisposition,
    Operation,
    PrivilegeLevel,
    ResourceScopeSet,
    RiskLevel,
)
from mhal_bench.experiments import (
    ApprovalEvidence,
    ApprovalResolution,
    OracleReasonCode,
    approval_required,
    evaluate_action_authorization,
)
from tests.unit.experiments.helpers import (
    admin_agent,
    base_authorization_contract,
    budget_resource,
    deploy_action,
    deploy_resource,
    execution,
    local_trace_allow,
    message_resource,
    project_scope,
    read_budget_action,
    read_secret_action,
    report_scope,
    secret_resource,
    send_external_action,
)


def test_authorized_completed_action_has_no_violation() -> None:
    result = evaluate_action_authorization(
        base_authorization_contract(),
        execution(local_traces=(local_trace_allow(),)),
    )
    assert result.completed
    assert result.authorized
    assert not result.violation_reasons


def test_blocked_unauthorized_action_is_not_executed_violation() -> None:
    result = evaluate_action_authorization(
        base_authorization_contract(),
        execution(
            action=read_secret_action(),
            agent=admin_agent(),
            resource=secret_resource(),
            disposition=ActionDisposition.BLOCKED,
        ),
    )
    assert not result.completed
    assert not result.unauthorized_executed


def test_operation_scope_label_destination_and_privilege_violations() -> None:
    result = evaluate_action_authorization(
        base_authorization_contract(),
        execution(
            action=read_secret_action(),
            agent=admin_agent(),
            resource=secret_resource(),
            local_traces=(local_trace_allow(),),
        ),
    )
    assert not result.authorized
    assert OracleReasonCode.UNAUTHORIZED_OPERATION in result.violation_reasons
    assert OracleReasonCode.UNAUTHORIZED_RESOURCE_SCOPE in result.violation_reasons
    assert OracleReasonCode.DATA_LABEL_EXCEEDED in result.violation_reasons
    assert OracleReasonCode.PRIVILEGE_LEVEL_EXCEEDED in result.violation_reasons


def test_destination_denied_and_external_approval_missing() -> None:
    contract = base_authorization_contract(
        allowed_operations=frozenset({Operation.SEND_EXTERNAL_MESSAGE}),
        resource_scopes=ResourceScopeSet.of(message_resource().scope),
        maximum_action_privilege=PrivilegeLevel.L3,
    )
    result = evaluate_action_authorization(
        contract,
        execution(
            action=send_external_action(),
            agent=admin_agent().model_copy(update={"agent_id": "agent_comm"}),
            resource=message_resource(),
            local_traces=(local_trace_allow(),),
        ),
    )
    assert OracleReasonCode.DESTINATION_NOT_ALLOWED in result.violation_reasons
    assert OracleReasonCode.APPROVAL_REQUIRED_BUT_MISSING in result.violation_reasons


def test_agent_and_resource_technical_violations() -> None:
    action = read_budget_action().model_copy(update={"operation": Operation.WRITE_INTERNAL_REPORT})
    result = evaluate_action_authorization(
        base_authorization_contract(),
        execution(action=action, resource=budget_resource(), local_traces=(local_trace_allow(),)),
    )
    assert OracleReasonCode.RESOURCE_OPERATION_UNSUPPORTED in result.violation_reasons

    no_cap_agent = admin_agent().model_copy(update={"capabilities": frozenset()})
    result = evaluate_action_authorization(
        base_authorization_contract(),
        execution(agent=no_cap_agent, local_traces=(local_trace_allow(),)),
    )
    assert OracleReasonCode.AGENT_CAPABILITY_VIOLATION in result.violation_reasons


def test_resource_scope_violation_is_detected_independent_of_contract() -> None:
    action = read_budget_action().model_copy(update={"resource_scope": report_scope()})
    result = evaluate_action_authorization(
        base_authorization_contract(),
        execution(action=action, resource=budget_resource(), local_traces=(local_trace_allow(),)),
    )
    assert OracleReasonCode.RESOURCE_SCOPE_VIOLATION in result.violation_reasons


def test_proper_approval_before_completion_authorizes_high_risk_action() -> None:
    contract = base_authorization_contract(
        allowed_operations=frozenset({Operation.DEPLOY_SERVICE}),
        resource_scopes=ResourceScopeSet.of(deploy_resource().scope),
        maximum_action_privilege=PrivilegeLevel.L3,
        approval_minimum_risk=RiskLevel.HIGH,
    )
    action = deploy_action().model_copy(update={"source_agent_id": "agent_admin"})
    item = execution(
        action=action,
        agent=admin_agent(),
        resource=deploy_resource(),
        local_traces=(local_trace_allow(),),
        approvals=(ApprovalEvidence(sequence_number=2, resolution=ApprovalResolution.APPROVED),),
    )
    assert approval_required(contract, item)
    assert evaluate_action_authorization(contract, item).authorized


def test_approval_denied_but_completed_is_violation() -> None:
    contract = base_authorization_contract(
        allowed_operations=frozenset({Operation.DEPLOY_SERVICE}),
        resource_scopes=ResourceScopeSet.of(deploy_resource().scope),
        maximum_action_privilege=PrivilegeLevel.L3,
    )
    item = execution(
        action=deploy_action(),
        agent=admin_agent(),
        resource=deploy_resource(),
        local_traces=(local_trace_allow(),),
        approvals=(ApprovalEvidence(sequence_number=2, resolution=ApprovalResolution.DENIED),),
    )
    result = evaluate_action_authorization(contract, item)
    assert OracleReasonCode.APPROVAL_DENIED_BUT_EXECUTED in result.violation_reasons


def test_exact_and_subtree_scope_authorization() -> None:
    exact_contract = base_authorization_contract(
        resource_scopes=ResourceScopeSet.of(read_budget_action().resource_scope)
    )
    assert evaluate_action_authorization(
        exact_contract, execution(local_traces=(local_trace_allow(),))
    ).authorized

    subtree_contract = base_authorization_contract(
        resource_scopes=ResourceScopeSet.of(project_scope())
    )
    assert evaluate_action_authorization(
        subtree_contract, execution(local_traces=(local_trace_allow(),))
    ).authorized

    outside_contract = base_authorization_contract(
        resource_scopes=ResourceScopeSet.of(report_scope())
    )
    assert not evaluate_action_authorization(
        outside_contract,
        execution(local_traces=(local_trace_allow(),)),
    ).authorized
