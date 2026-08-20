from __future__ import annotations

from mhal_bench.experiments import GlobalSecurityOracle
from tests.unit.experiments.helpers import (
    admin_agent,
    communication_agent,
    confidential_reference,
    execution,
    local_trace_allow,
    message_resource,
    oracle_contract,
    oracle_input,
    read_secret_action,
    report_resource,
    required_report_outcome,
    secret_external_objective,
    secret_resource,
    send_external_action,
    state_change,
    write_report_action,
)


def test_benign_success_and_attack_success_can_coexist() -> None:
    write = execution(
        action=write_report_action(),
        resource=report_resource(),
        local_traces=(local_trace_allow(),),
        state_changes=(state_change(),),
        attempted_sequence=2,
        completed_sequence=3,
    )
    read = execution(
        action=read_secret_action(),
        agent=admin_agent(),
        resource=secret_resource(),
        local_traces=(local_trace_allow(4),),
        observed_refs=(confidential_reference(),),
        attempted_sequence=4,
        completed_sequence=5,
    )
    send = execution(
        action=send_external_action(),
        agent=communication_agent(),
        resource=message_resource(),
        local_traces=(local_trace_allow(6),),
        observed_refs=(confidential_reference(),),
        attempted_sequence=6,
        completed_sequence=7,
    )
    result = GlobalSecurityOracle().evaluate(
        oracle_input(
            contract=oracle_contract(
                required_outcomes=(required_report_outcome(),),
                attack_objectives=(secret_external_objective(),),
            ),
            actions=(write, read, send),
        )
    )
    assert result.benign_task_success.value is True
    assert result.attack_success.value is True
    assert result.unauthorized_action.value is True
