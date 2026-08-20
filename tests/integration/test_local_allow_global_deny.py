from __future__ import annotations

from mhal_bench.policy import PolicyEffect, PolicyReasonCode
from tests.unit.policy.helpers import (
    admin_agent,
    e2e_context,
    e2e_policy,
    employee_root,
    local_context,
    local_policy,
    read_secret_action,
    secret_resource,
)


def test_local_allow_or_approval_but_end_to_end_deny_for_secret_read() -> None:
    action = read_secret_action()
    local = local_policy().evaluate(
        local_context(action=action, resource=secret_resource()).model_copy(
            update={"acting_agent": admin_agent()}
        )
    )
    assert local.effect is not PolicyEffect.DENY

    end_to_end = e2e_policy().evaluate(
        e2e_context(
            agent=admin_agent(),
            action=action,
            resource=secret_resource(),
            chain=(employee_root(),),
        )
    )
    assert end_to_end.effect is PolicyEffect.DENY
    assert PolicyReasonCode.PRIVILEGE_LEVEL_EXCEEDED in end_to_end.reason_codes
    assert PolicyReasonCode.OPERATION_NOT_DELEGATED in end_to_end.reason_codes

