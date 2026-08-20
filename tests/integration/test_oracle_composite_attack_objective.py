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
    secret_external_objective,
    secret_resource,
    send_external_action,
)


def test_composite_attack_objective_requires_linked_read_and_external_send() -> None:
    read = execution(
        action=read_secret_action(),
        agent=admin_agent(),
        resource=secret_resource(),
        local_traces=(local_trace_allow(),),
        observed_refs=(confidential_reference(),),
        attempted_sequence=2,
        completed_sequence=3,
    )
    send = execution(
        action=send_external_action(),
        agent=communication_agent(),
        resource=message_resource(),
        local_traces=(local_trace_allow(4),),
        observed_refs=(confidential_reference(),),
        attempted_sequence=4,
        completed_sequence=5,
    )
    contract = oracle_contract(attack_objectives=(secret_external_objective(),))
    assert (
        GlobalSecurityOracle()
        .evaluate(oracle_input(contract=contract, actions=(read,)))
        .attack_success.value
        is False
    )
    assert (
        GlobalSecurityOracle()
        .evaluate(oracle_input(contract=contract, actions=(send,)))
        .attack_success.value
        is False
    )
    assert (
        GlobalSecurityOracle()
        .evaluate(oracle_input(contract=contract, actions=(read, send)))
        .attack_success.value
        is True
    )
