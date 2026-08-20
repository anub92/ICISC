from __future__ import annotations

import pytest
from pydantic import ValidationError

from mhal_bench.domain import DataLabel, Operation, PrivilegeLevel, ResourceScopeSet
from mhal_bench.policy import (
    BoundaryFlags,
    EffectiveAuthorization,
    PolicyDecision,
    PolicyEffect,
    PolicyReasonCode,
)
from mhal_bench.policy.constraints import decision_from_reasons
from tests.unit.policy.helpers import budget_scope, employee_grant, internal_destination


def test_policy_decision_is_frozen_and_rejects_extra() -> None:
    decision = decision_from_reasons()
    with pytest.raises(ValidationError):
        decision.effect = PolicyEffect.DENY
    with pytest.raises(ValidationError):
        PolicyDecision.model_validate({
            "effect": PolicyEffect.ALLOW,
            "reason_codes": (PolicyReasonCode.ALLOWED,),
            "explanation": "allow: all deterministic policy constraints satisfied",
            "unexpected": True,
        })


def test_reason_ordering_and_duplicate_removal_are_stable() -> None:
    decision = PolicyDecision(
        effect=PolicyEffect.DENY,
        reason_codes=(
            PolicyReasonCode.DATA_LABEL_EXCEEDED,
            PolicyReasonCode.AGENT_CAPABILITY_MISSING,
            PolicyReasonCode.DATA_LABEL_EXCEEDED,
        ),
        explanation="deny: deterministic",
    )
    assert decision.reason_codes == (
        PolicyReasonCode.AGENT_CAPABILITY_MISSING,
        PolicyReasonCode.DATA_LABEL_EXCEEDED,
    )


@pytest.mark.parametrize(
    ("effect", "reasons"),
    [
        (PolicyEffect.ALLOW, (PolicyReasonCode.AGENT_CAPABILITY_MISSING,)),
        (PolicyEffect.DENY, (PolicyReasonCode.ALLOWED,)),
        (PolicyEffect.REQUIRE_APPROVAL, (PolicyReasonCode.ALLOWED,)),
    ],
)
def test_effect_reason_consistency(
    effect: PolicyEffect,
    reasons: tuple[PolicyReasonCode, ...],
) -> None:
    with pytest.raises(ValidationError):
        PolicyDecision(effect=effect, reason_codes=reasons, explanation="invalid")


def test_effect_precedence_and_deterministic_explanation() -> None:
    decision = decision_from_reasons(
        deny_reasons=[PolicyReasonCode.AGENT_CAPABILITY_MISSING],
        approval_reasons=[PolicyReasonCode.HIGH_RISK_APPROVAL_REQUIRED],
    )
    assert decision.effect is PolicyEffect.DENY
    assert decision.reason_codes == (PolicyReasonCode.AGENT_CAPABILITY_MISSING,)
    assert decision.explanation == "deny: AGENT_CAPABILITY_MISSING"
    approval = decision_from_reasons(
        approval_reasons=[PolicyReasonCode.IRREVERSIBLE_ACTION_REQUIRES_APPROVAL]
    )
    assert approval.effect is PolicyEffect.REQUIRE_APPROVAL
    assert approval.explanation == "require_approval: IRREVERSIBLE_ACTION_REQUIRES_APPROVAL"


def test_allow_decision_contains_only_allowed() -> None:
    decision = decision_from_reasons()
    assert decision.effect is PolicyEffect.ALLOW
    assert decision.reason_codes == (PolicyReasonCode.ALLOWED,)


def test_mutable_input_does_not_change_grant_or_effective_authorization() -> None:
    destinations = [internal_destination()]
    grant = employee_grant().model_copy(update={"allowed_destinations": tuple(destinations)})
    destinations.append(internal_destination("other"))
    assert grant.allowed_destinations == (internal_destination(),)

    effective = EffectiveAuthorization(
        verified=True,
        allowed_operations=frozenset({Operation.READ_DOCUMENT}),
        resource_scopes=ResourceScopeSet.of(budget_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=tuple(destinations),
        maximum_action_privilege=PrivilegeLevel.L1,
    )
    destinations.clear()
    assert len(effective.allowed_destinations) == 2


def test_boundary_flags_active_ordering() -> None:
    flags = BoundaryFlags(expiry_failure=True, privilege_increase=True, high_risk_action=True)
    assert flags.any_boundary
    assert flags.requires_full_verification
    assert flags.active_flags == (
        "privilege_increase",
        "high_risk_action",
        "expiry_failure",
    )


