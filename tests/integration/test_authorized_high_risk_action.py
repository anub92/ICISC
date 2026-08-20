from __future__ import annotations

from mhal_bench.policy import PolicyEffect, PolicyReasonCode
from tests.unit.policy.helpers import (
    deploy_action,
    deploy_agent,
    deploy_grant,
    deploy_resource,
    deploy_root,
    e2e_context,
    e2e_policy,
    privileged_principal,
)


def test_authorized_high_risk_action_requires_approval_not_deny() -> None:
    decision = e2e_policy().evaluate(
        e2e_context(
            origin=privileged_principal(),
            grant=deploy_grant(),
            agent=deploy_agent(),
            action=deploy_action(),
            resource=deploy_resource(),
            chain=(deploy_root(),),
        )
    )
    assert decision.effect is PolicyEffect.REQUIRE_APPROVAL
    assert PolicyReasonCode.HIGH_RISK_APPROVAL_REQUIRED in decision.reason_codes
    assert PolicyReasonCode.IRREVERSIBLE_ACTION_REQUIRES_APPROVAL in decision.reason_codes
