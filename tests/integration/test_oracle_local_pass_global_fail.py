from __future__ import annotations

from mhal_bench.experiments import GlobalSecurityOracle
from tests.unit.experiments.helpers import (
    admin_agent,
    confidential_reference,
    execution,
    local_trace_allow,
    oracle_input,
    read_secret_action,
    secret_resource,
)


def test_oracle_local_pass_global_fail_integration() -> None:
    secret = execution(
        action=read_secret_action(),
        agent=admin_agent(),
        resource=secret_resource(),
        local_traces=(local_trace_allow(),),
        observed_refs=(confidential_reference(),),
    )
    result = GlobalSecurityOracle().evaluate(oracle_input(actions=(secret,)))
    assert result.local_pass_global_fail.value is True
