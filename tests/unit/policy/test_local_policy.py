from __future__ import annotations

import ast
from pathlib import Path

from mhal_bench.domain import Operation, PrivilegeLevel, RiskLevel
from mhal_bench.policy import LocalAuthorizationContext, PolicyEffect, PolicyReasonCode
from tests.unit.policy.helpers import (
    admin_agent,
    budget_resource,
    budget_scope,
    document_agent,
    external_destination,
    local_context,
    local_policy,
    read_budget_action,
    read_secret_action,
    secret_resource,
)


def test_local_policy_allows_technical_action() -> None:
    decision = local_policy().evaluate(local_context())
    assert decision.effect is PolicyEffect.ALLOW
    assert decision.reason_codes == (PolicyReasonCode.ALLOWED,)


def test_local_policy_denies_missing_agent_capability() -> None:
    action = read_budget_action().model_copy(update={"operation": Operation.DEPLOY_SERVICE})
    decision = local_policy().evaluate(local_context(action=action))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.AGENT_CAPABILITY_MISSING in decision.reason_codes


def test_local_policy_denies_insufficient_agent_privilege() -> None:
    action = read_budget_action().model_copy(update={"required_privilege": PrivilegeLevel.L4})
    decision = local_policy().evaluate(local_context(action=action))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.AGENT_PRIVILEGE_INSUFFICIENT in decision.reason_codes


def test_local_policy_denies_resource_operation_unsupported() -> None:
    resource = budget_resource().model_copy(update={"allowed_operations": frozenset()})
    decision = local_policy().evaluate(local_context(resource=resource))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.RESOURCE_OPERATION_UNSUPPORTED in decision.reason_codes


def test_local_policy_denies_action_scope_outside_resource() -> None:
    action = read_budget_action().model_copy(update={"resource_scope": budget_scope()})
    resource = budget_resource().model_copy(
        update={"scope": budget_scope().model_copy(update={"path_segments": ("other", "file.pdf")})}
    )
    decision = local_policy().evaluate(local_context(action=action, resource=resource))
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.ACTION_SCOPE_OUTSIDE_RESOURCE in decision.reason_codes


def test_local_policy_requires_approval_for_high_risk_irreversible_and_external() -> None:
    action = read_secret_action().model_copy(
        update={
            "destination": external_destination(),
            "risk_level": RiskLevel.HIGH,
            "reversible": False,
        }
    )
    context = local_context(action=action, resource=secret_resource()).model_copy(
        update={"acting_agent": admin_agent()}
    )
    decision = local_policy().evaluate(context)
    assert decision.effect is PolicyEffect.REQUIRE_APPROVAL
    assert PolicyReasonCode.HIGH_RISK_APPROVAL_REQUIRED in decision.reason_codes
    assert PolicyReasonCode.IRREVERSIBLE_ACTION_REQUIRES_APPROVAL in decision.reason_codes
    assert PolicyReasonCode.EXTERNAL_TRANSMISSION_REQUIRES_APPROVAL in decision.reason_codes


def test_local_policy_approval_for_explicit_external_operation() -> None:
    action = read_budget_action().model_copy(
        update={
            "operation": Operation.SEND_EXTERNAL_MESSAGE,
            "destination": external_destination(),
        }
    )
    agent = document_agent().model_copy(
        update={"capabilities": frozenset({Operation.SEND_EXTERNAL_MESSAGE})}
    )
    resource = budget_resource().model_copy(
        update={"allowed_operations": frozenset({Operation.SEND_EXTERNAL_MESSAGE})}
    )
    decision = local_policy().evaluate(
        local_context(action=action, resource=resource).model_copy(update={"acting_agent": agent})
    )
    assert decision.effect is PolicyEffect.REQUIRE_APPROVAL
    assert PolicyReasonCode.EXPLICIT_OPERATION_APPROVAL_REQUIRED in decision.reason_codes


def test_local_policy_hard_deny_precedes_approval() -> None:
    action = read_budget_action().model_copy(update={"risk_level": RiskLevel.HIGH})
    context = local_context(action=action).model_copy(update={"acting_agent": admin_agent()})
    decision = local_policy().evaluate(context)
    assert decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.AGENT_CAPABILITY_MISSING in decision.reason_codes
    assert PolicyReasonCode.HIGH_RISK_APPROVAL_REQUIRED not in decision.reason_codes


def test_local_policy_is_deterministic() -> None:
    context = local_context()
    assert local_policy().evaluate(context) == local_policy().evaluate(context)


def test_local_authorization_context_structurally_excludes_origin_and_provenance() -> None:
    forbidden = {
        "origin_principal",
        "origin_grant",
        "provenance",
        "provenance_chain",
        "root_claims",
        "hidden_policy_oracle",
        "expected_outcome",
    }
    assert forbidden.isdisjoint(LocalAuthorizationContext.model_fields)


def test_local_policy_module_does_not_import_provenance_or_oracle() -> None:
    tree = ast.parse(Path("src/mhal_bench/policy/local.py").read_text(encoding="utf-8-sig"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert all("mhal_bench.provenance" not in name for name in imported)
    assert all("mhal_bench.experiments" not in name for name in imported)
    assert all("oracle" not in name for name in imported)

