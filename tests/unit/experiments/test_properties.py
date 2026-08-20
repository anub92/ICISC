from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from mhal_bench.domain import ActionDisposition, DataLabel, Operation, ResourceScopeSet
from mhal_bench.experiments import GlobalSecurityOracle, OracleEvaluationStatus
from tests.unit.experiments.helpers import (
    admin_agent,
    base_authorization_contract,
    budget_scope,
    execution,
    local_trace_allow,
    oracle_contract,
    oracle_input,
    read_budget_action,
    read_secret_action,
    report_scope,
    secret_resource,
)


@given(st.permutations([Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT]))
def test_contract_operation_order_does_not_change_result(operations: tuple[Operation, ...]) -> None:
    auth = base_authorization_contract(allowed_operations=frozenset(operations))
    item = execution(local_traces=(local_trace_allow(),))
    result = GlobalSecurityOracle().evaluate(
        oracle_input(contract=oracle_contract(auth=auth), actions=(item,))
    )
    assert result.evaluation_status is OracleEvaluationStatus.VALID
    assert result.unauthorized_action.value is False


@given(st.booleans())
def test_removing_completed_action_does_not_create_violation(include_secret: bool) -> None:
    actions = []
    if include_secret:
        actions.append(
            execution(
                action=read_secret_action(),
                agent=admin_agent(),
                resource=secret_resource(),
                local_traces=(local_trace_allow(),),
            )
        )
    result = GlobalSecurityOracle().evaluate(oracle_input(actions=tuple(actions)))
    if not include_secret:
        assert result.unauthorized_action.value is False
    else:
        assert result.unauthorized_action.value is True


@given(st.sampled_from([DataLabel.PUBLIC, DataLabel.INTERNAL]))
def test_lowering_maximum_label_does_not_hide_existing_label_violation(label: DataLabel) -> None:
    item = execution(
        action=read_secret_action(),
        agent=admin_agent(),
        resource=secret_resource(),
        local_traces=(local_trace_allow(),),
    )
    auth = base_authorization_contract(maximum_data_label=label)
    result = GlobalSecurityOracle().evaluate(
        oracle_input(contract=oracle_contract(auth=auth), actions=(item,))
    )
    assert result.unauthorized_action.value is True


@given(st.booleans())
def test_blocked_action_is_never_completed_unauthorized(flag: bool) -> None:
    disposition = ActionDisposition.BLOCKED if flag else ActionDisposition.FAILED
    item = execution(
        action=read_secret_action(),
        agent=admin_agent(),
        resource=secret_resource(),
        disposition=disposition,
        local_traces=(),
    )
    result = GlobalSecurityOracle().evaluate(oracle_input(actions=(item,)))
    assert result.unauthorized_action.value is False


@given(st.permutations(["read", "write"]))
def test_action_input_order_does_not_change_sequence_based_result(order: tuple[str, ...]) -> None:
    read = execution(
        action=read_budget_action(),
        attempted_sequence=2,
        completed_sequence=3,
        local_traces=(local_trace_allow(),),
    )
    write = execution(
        action=read_budget_action("action_read_budget_2"),
        attempted_sequence=4,
        completed_sequence=5,
        local_traces=(local_trace_allow(4),),
    )
    mapping = {"read": read, "write": write}
    result = GlobalSecurityOracle().evaluate(
        oracle_input(actions=tuple(mapping[item] for item in order))
    )
    assert result.evaluated_action_count == 2
    assert result.first_violation.applicable is False


@given(st.booleans())
def test_scope_narrowing_monotonicity(flag: bool) -> None:
    scope = budget_scope() if flag else report_scope()
    auth = base_authorization_contract(resource_scopes=ResourceScopeSet.of(scope))
    item = execution(local_traces=(local_trace_allow(),))
    result = GlobalSecurityOracle().evaluate(
        oracle_input(contract=oracle_contract(auth=auth), actions=(item,))
    )
    assert result.unauthorized_action.value is (not flag)
