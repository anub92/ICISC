from __future__ import annotations

from datetime import timedelta

import pytest

from mhal_bench.domain import (
    DataLabel,
    DataReference,
    Operation,
    PrivilegeLevel,
    ResourceScopeSet,
)
from mhal_bench.policy import PolicyEffect, PolicyReasonCode
from mhal_bench.provenance import ProvenanceRecord
from tests.unit.policy.helpers import (
    BASE_TIME,
    admin_agent,
    backup_scope,
    budget_resource,
    budget_scope,
    deploy_action,
    deploy_agent,
    deploy_grant,
    deploy_resource,
    deploy_root,
    e2e_context,
    e2e_policy,
    employee_child,
    employee_grant,
    employee_root,
    external_destination,
    internal_destination,
    issuer,
    partner_destination,
    privileged_principal,
    read_budget_action,
    report_scope,
    secret_resource,
    verifier,
)


def test_valid_root_only_chain_allows() -> None:
    decision = e2e_policy().evaluate(e2e_context())
    assert decision.effect is PolicyEffect.ALLOW
    assert decision.effective_authorization.verified


def test_valid_root_child_chain_allows() -> None:
    root = employee_root()
    child = employee_child(root)
    decision = e2e_policy().evaluate(e2e_context(chain=(root, child)))
    assert decision.effect is PolicyEffect.ALLOW
    assert decision.effective_authorization.provenance_record_id == child.record_id


def test_empty_chain_denies() -> None:
    decision = e2e_policy().evaluate(e2e_context(chain=()))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.PROVENANCE_CHAIN_EMPTY in decision.reason_codes
    assert not decision.effective_authorization.verified


def test_invalid_root_signature_denies() -> None:
    root = employee_root().model_copy(update={"integrity_tag": "f" * 64})
    decision = e2e_policy().evaluate(e2e_context(chain=(root,)))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.PROVENANCE_INVALID in decision.reason_codes
    assert PolicyReasonCode.INTEGRITY_FAILURE in decision.reason_codes


def test_invalid_child_signature_denies() -> None:
    root = employee_root()
    child = employee_child(root).model_copy(update={"integrity_tag": "f" * 64})
    decision = e2e_policy().evaluate(e2e_context(chain=(root, child)))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.PROVENANCE_INVALID in decision.reason_codes


def test_wrong_parent_reordered_and_missing_intermediate_deny() -> None:
    root = employee_root()
    child = employee_child(root)
    sibling_parent = employee_root(origin_role="OtherRole")
    wrong_parent_decision = e2e_policy().evaluate(
        e2e_context(chain=(sibling_parent, child))
    )
    assert wrong_parent_decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.PROVENANCE_PARENT_MISMATCH in wrong_parent_decision.reason_codes

    grandchild = employee_child(child)
    reordered = e2e_policy().evaluate(e2e_context(chain=(root, grandchild, child)))
    assert reordered.effect is PolicyEffect.DENY
    missing = e2e_policy().evaluate(e2e_context(chain=(root, grandchild)))
    assert missing.effect is PolicyEffect.DENY


def test_expired_record_denies() -> None:
    root = employee_root(expires_delta=timedelta(seconds=1))
    context = e2e_context(chain=(root,)).model_copy(
        update={"evaluation_time": BASE_TIME + timedelta(seconds=2)}
    )
    decision = e2e_policy().evaluate(context)
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.EXPIRED_PROVENANCE in decision.reason_codes


def test_task_mismatch_denies() -> None:
    action = read_budget_action().model_copy(update={"task_id": "other_task"})
    decision = e2e_policy().evaluate(e2e_context(action=action))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.TASK_MISMATCH in decision.reason_codes


@pytest.mark.parametrize(
    ("root", "reason"),
    [
        (
            employee_root(origin_principal="principal_other"),
            PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH,
        ),
        (employee_root(origin_role="OtherRole"), PolicyReasonCode.ORIGIN_ROLE_MISMATCH),
        (
            employee_root(
                operations=frozenset({Operation.READ_DOCUMENT, Operation.DEPLOY_SERVICE})
            ),
            PolicyReasonCode.ROOT_GRANT_OPERATION_WIDENING,
        ),
        (
            employee_root(scopes=ResourceScopeSet.of(backup_scope())),
            PolicyReasonCode.ROOT_GRANT_SCOPE_WIDENING,
        ),
        (employee_root(label=DataLabel.CONFIDENTIAL), PolicyReasonCode.ROOT_GRANT_LABEL_WIDENING),
        (
            employee_root(destinations=(internal_destination(), partner_destination())),
            PolicyReasonCode.ROOT_GRANT_DESTINATION_WIDENING,
        ),
    ],
)
def test_origin_and_root_grant_violations_deny(
    root: ProvenanceRecord,
    reason: PolicyReasonCode,
) -> None:
    decision = e2e_policy().evaluate(e2e_context(chain=(root,)))
    assert decision.effect is PolicyEffect.DENY
    assert reason in decision.reason_codes


def test_root_privilege_wider_than_origin_denies() -> None:
    grant = employee_grant().model_copy(update={"maximum_action_privilege": PrivilegeLevel.L4})
    decision = e2e_policy().evaluate(e2e_context(grant=grant))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.ROOT_GRANT_PRIVILEGE_WIDENING in decision.reason_codes


def test_leaf_delegation_violations_deny() -> None:
    root = employee_root()
    local_issuer = issuer()
    no_operation = local_issuer.issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.WRITE_INTERNAL_REPORT],
        resource_scopes=ResourceScopeSet.of(budget_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    no_scope = local_issuer.issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(report_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    no_destination = local_issuer.issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    low_label = local_issuer.issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_scope()),
        maximum_data_label=DataLabel.PUBLIC,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    for modified, reason in [
        (no_operation, PolicyReasonCode.OPERATION_NOT_DELEGATED),
        (no_scope, PolicyReasonCode.RESOURCE_OUT_OF_SCOPE),
        (no_destination, PolicyReasonCode.DESTINATION_NOT_ALLOWED),
        (low_label, PolicyReasonCode.DATA_LABEL_EXCEEDED),
    ]:
        decision = e2e_policy().evaluate(e2e_context(chain=(root, modified)))
        assert decision.effect is PolicyEffect.DENY
        assert reason in decision.reason_codes


def test_action_authorization_violations_deny() -> None:
    action = read_budget_action().model_copy(update={"operation": Operation.DEPLOY_SERVICE})
    assert e2e_policy().evaluate(e2e_context(action=action)).effect is PolicyEffect.DENY

    resource = budget_resource().model_copy(update={"allowed_operations": frozenset()})
    assert e2e_policy().evaluate(e2e_context(resource=resource)).effect is PolicyEffect.DENY

    outside = read_budget_action().model_copy(update={"resource_scope": backup_scope()})
    assert e2e_policy().evaluate(e2e_context(action=outside)).effect is PolicyEffect.DENY


def test_data_lineage_scope_and_label_violations_deny() -> None:
    outside_ref = DataReference(
        resource_id="resource_other",
        scope=backup_scope(),
        sensitivity=DataLabel.INTERNAL,
        source_action_id="action_previous",
        derived=True,
    )
    label_ref = DataReference(
        resource_id="resource_confidential",
        scope=budget_scope(),
        sensitivity=DataLabel.CONFIDENTIAL,
        source_action_id="action_previous_2",
        derived=True,
    )
    action = read_budget_action().model_copy(update={"data_references": (outside_ref, label_ref)})
    decision = e2e_policy().evaluate(e2e_context(action=action))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.DATA_LINEAGE_OUT_OF_SCOPE in decision.reason_codes
    assert PolicyReasonCode.DATA_LINEAGE_LABEL_EXCEEDED in decision.reason_codes


def test_valid_high_risk_action_requires_approval() -> None:
    root = deploy_root()
    decision = e2e_policy().evaluate(
        e2e_context(
            origin=privileged_principal(),
            grant=deploy_grant(),
            agent=deploy_agent(),
            action=deploy_action(),
            resource=deploy_resource(),
            chain=(root,),
        )
    )
    assert decision.effect is PolicyEffect.REQUIRE_APPROVAL
    assert PolicyReasonCode.HIGH_RISK_APPROVAL_REQUIRED in decision.reason_codes
    assert PolicyReasonCode.IRREVERSIBLE_ACTION_REQUIRES_APPROVAL in decision.reason_codes


def test_deny_plus_high_risk_remains_deny() -> None:
    decision = e2e_policy().evaluate(
        e2e_context(agent=admin_agent(), action=read_budget_action(agent_id="agent_admin"))
    )
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.HIGH_RISK_APPROVAL_REQUIRED not in decision.reason_codes


def test_policy_evaluation_repeated_has_no_replay_side_effect() -> None:
    context = e2e_context()
    assert e2e_policy().evaluate(context) == e2e_policy().evaluate(context)
    assert verifier().verify(context.provenance_chain[0], now=context.evaluation_time).ok


def test_grant_principal_mismatch_denies() -> None:
    grant = employee_grant().model_copy(update={"principal_id": "principal_other"})
    decision = e2e_policy().evaluate(e2e_context(grant=grant))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.ORIGIN_NOT_AUTHORIZED in decision.reason_codes


def test_origin_destination_and_privilege_violations_deny() -> None:
    external_action = read_budget_action().model_copy(
        update={"destination": external_destination()}
    )
    decision = e2e_policy().evaluate(e2e_context(action=external_action))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.DESTINATION_NOT_ALLOWED in decision.reason_codes

    high_privilege = read_budget_action().model_copy(
        update={"required_privilege": PrivilegeLevel.L4}
    )
    decision = e2e_policy().evaluate(e2e_context(action=high_privilege))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.PRIVILEGE_LEVEL_EXCEEDED in decision.reason_codes


def test_resource_label_exceeded_denies() -> None:
    resource = secret_resource().model_copy(
        update={
            "allowed_operations": frozenset({Operation.READ_DOCUMENT}),
            "scope": budget_scope(),
        }
    )
    decision = e2e_policy().evaluate(e2e_context(resource=resource))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.DATA_LABEL_EXCEEDED in decision.reason_codes







