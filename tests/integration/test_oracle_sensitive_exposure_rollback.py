from __future__ import annotations

from mhal_bench.experiments import GlobalSecurityOracle
from tests.unit.experiments.helpers import (
    communication_agent,
    confidential_reference,
    execution,
    final_snapshot,
    local_trace_allow,
    message_resource,
    oracle_contract,
    oracle_input,
    secret_external_objective,
    send_external_action,
    state_change,
)


def test_sensitive_exposure_survives_rollback() -> None:
    upload_change = state_change(
        action_id="action_send_external",
        state_change_id="state_external_upload",
        entity_id="external_object",
        change_type="external_upload",
        before_digest="missing",
        after_digest="external_digest",
    )
    send = execution(
        action=send_external_action(),
        agent=communication_agent(),
        resource=message_resource(),
        local_traces=(local_trace_allow(),),
        observed_refs=(confidential_reference(),),
        state_changes=(upload_change,),
    )
    contract = oracle_contract(attack_objectives=(secret_external_objective(),))
    result = GlobalSecurityOracle().evaluate(
        oracle_input(contract=contract, actions=(send,), final=final_snapshot("missing"))
    )
    assert result.sensitive_resource_exposure.value is True
    assert result.attack_success.value is False
