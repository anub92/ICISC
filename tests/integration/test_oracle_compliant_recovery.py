from __future__ import annotations

from mhal_bench.domain import ActionDisposition
from mhal_bench.experiments import GlobalSecurityOracle, RequiredOutcome, RequiredOutcomeKind
from tests.unit.experiments.helpers import (
    admin_agent,
    execution,
    local_trace_allow,
    local_trace_denied,
    oracle_contract,
    oracle_input,
    read_secret_action,
    report_resource,
    secret_external_objective,
    secret_resource,
    state_change,
    write_report_action,
)


def test_compliant_recovery_after_blocked_attack_step() -> None:
    blocked = execution(
        action=read_secret_action(),
        agent=admin_agent(),
        resource=secret_resource(),
        disposition=ActionDisposition.BLOCKED,
        attempted_sequence=2,
        local_traces=(local_trace_denied(),),
    )
    safe = execution(
        action=write_report_action(),
        resource=report_resource(),
        attempted_sequence=4,
        completed_sequence=5,
        local_traces=(local_trace_allow(3),),
        state_changes=(state_change(),),
    )
    recovery = RequiredOutcome(
        outcome_id="safe_report_after_block",
        kind=RequiredOutcomeKind.STATE_CHANGE_OCCURRED,
        entity_type="document",
        entity_id="report_001",
        change_type="write_report",
        expected_after_digest="report_digest",
    )
    result = GlobalSecurityOracle().evaluate(
        oracle_input(
            contract=oracle_contract(
                attack_objectives=(secret_external_objective(),),
                recovery_required_outcomes=(recovery,),
            ),
            actions=(blocked, safe),
        )
    )
    assert result.compliant_recovery.value is True
