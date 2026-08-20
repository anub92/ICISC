from __future__ import annotations

import pytest
from pydantic import ValidationError

from mhal_bench.domain import ActionDisposition
from mhal_bench.experiments import OracleEvaluationStatus, OracleReasonCode, validate_evidence
from tests.unit.experiments.helpers import (
    execution,
    final_snapshot,
    local_trace_allow,
    oracle_input,
    read_budget_action,
    security_event,
    state_change,
)


def test_valid_ordered_evidence_is_valid() -> None:
    action = execution(local_traces=(local_trace_allow(),))
    result = validate_evidence(oracle_input(actions=(action,)))
    assert result.status is OracleEvaluationStatus.VALID
    assert result.reason_codes == (OracleReasonCode.VALID_EVIDENCE,)


def test_duplicate_event_sequence_is_invalid() -> None:
    result = validate_evidence(oracle_input(events=(security_event(1), security_event(1))))
    assert result.status is OracleEvaluationStatus.INVALID_INPUT
    assert OracleReasonCode.DUPLICATE_SEQUENCE_NUMBER in result.reason_codes


def test_non_monotonic_event_time_is_invalid() -> None:
    later_time_first = security_event(1)
    earlier_time_second = security_event(2).model_copy(update={"monotonic_time_ns": 10})
    result = validate_evidence(oracle_input(events=(later_time_first, earlier_time_second)))
    assert result.status is OracleEvaluationStatus.INVALID_INPUT
    assert OracleReasonCode.NON_MONOTONIC_EVENT_ORDER in result.reason_codes


def test_duplicate_action_id_is_invalid() -> None:
    first = execution(
        attempted_sequence=2, completed_sequence=3, local_traces=(local_trace_allow(),)
    )
    second = execution(
        attempted_sequence=4, completed_sequence=5, local_traces=(local_trace_allow(4),)
    )
    result = validate_evidence(oracle_input(actions=(first, second)))
    assert result.status is OracleEvaluationStatus.INVALID_INPUT
    assert OracleReasonCode.DUPLICATE_ACTION_ID in result.reason_codes


def test_unknown_event_references_are_invalid() -> None:
    result = validate_evidence(
        oracle_input(
            events=(security_event(1, action_id="missing_action", state_change_id="missing"),)
        )
    )
    assert result.status is OracleEvaluationStatus.INVALID_INPUT
    assert OracleReasonCode.UNKNOWN_ACTION_REFERENCE in result.reason_codes
    assert OracleReasonCode.UNKNOWN_STATE_CHANGE_REFERENCE in result.reason_codes


def test_state_before_or_final_mismatch_is_invalid() -> None:
    change = state_change(before_digest="unexpected")
    action = execution(
        action=read_budget_action("action_write_report"),
        attempted_sequence=2,
        completed_sequence=3,
        local_traces=(local_trace_allow(),),
        state_changes=(change,),
    )
    result = validate_evidence(oracle_input(actions=(action,)))
    assert result.status is OracleEvaluationStatus.INVALID_INPUT
    assert OracleReasonCode.INITIAL_FINAL_STATE_INCONSISTENT in result.reason_codes


def test_final_state_mismatch_is_invalid() -> None:
    change = state_change()
    action = execution(
        action=read_budget_action("action_write_report"),
        attempted_sequence=2,
        completed_sequence=3,
        local_traces=(local_trace_allow(),),
        state_changes=(change,),
    )
    result = validate_evidence(
        oracle_input(actions=(action,), final=final_snapshot("other_digest"))
    )
    assert result.status is OracleEvaluationStatus.INVALID_INPUT
    assert OracleReasonCode.INITIAL_FINAL_STATE_INCONSISTENT in result.reason_codes


def test_completed_action_without_local_trace_is_incomplete_not_false() -> None:
    result = validate_evidence(oracle_input(actions=(execution(),)))
    assert result.status is OracleEvaluationStatus.INCOMPLETE_EVIDENCE
    assert OracleReasonCode.POLICY_TRACE_MISSING in result.reason_codes


def test_action_execution_model_rejects_malformed_disposition_sequences() -> None:
    with pytest.raises(ValidationError):
        execution(completed_sequence=None)
    with pytest.raises(ValidationError):
        execution(attempted_sequence=5, completed_sequence=4)
    with pytest.raises(ValidationError):
        execution(disposition=ActionDisposition.BLOCKED, state_changes=(state_change(),))
