"""Evidence validation before deterministic oracle evaluation."""

from __future__ import annotations

from mhal_bench.domain.events import thaw_json_value
from mhal_bench.experiments.evidence import ActionExecutionEvidence, OracleEvaluationInput
from mhal_bench.experiments.oracle_enums import (
    EvidenceType,
    OracleEvaluationStatus,
    OracleReasonCode,
)
from mhal_bench.experiments.oracle_models import EvidenceRef, OracleModel


class EvidenceValidationResult(OracleModel):
    """Validation result for oracle input evidence."""

    status: OracleEvaluationStatus
    reason_codes: tuple[OracleReasonCode, ...]
    evidence: tuple[EvidenceRef, ...]


_INVALID_REASONS = {
    OracleReasonCode.DUPLICATE_SEQUENCE_NUMBER,
    OracleReasonCode.NON_MONOTONIC_EVENT_ORDER,
    OracleReasonCode.DUPLICATE_ACTION_ID,
    OracleReasonCode.UNKNOWN_ACTION_REFERENCE,
    OracleReasonCode.UNKNOWN_STATE_CHANGE_REFERENCE,
    OracleReasonCode.COMPLETION_EVENT_MISSING,
    OracleReasonCode.STATE_CHANGE_WITHOUT_COMPLETED_ACTION,
    OracleReasonCode.INITIAL_FINAL_STATE_INCONSISTENT,
    OracleReasonCode.TASK_MISMATCH,
}


def validate_evidence(input_data: OracleEvaluationInput) -> EvidenceValidationResult:
    """Validate trajectory evidence without mutating or consuming runtime state."""
    reasons: list[OracleReasonCode] = []
    evidence: list[EvidenceRef] = []

    _validate_task_identity(input_data, reasons, evidence)
    _validate_security_events(input_data, reasons, evidence)
    _validate_actions(input_data.action_executions, reasons, evidence)
    _validate_references(input_data, reasons, evidence)
    _validate_state_consistency(input_data, reasons, evidence)
    _validate_trace_completeness(input_data.action_executions, reasons, evidence)

    if not reasons:
        reasons.append(OracleReasonCode.VALID_EVIDENCE)
    status = OracleEvaluationStatus.VALID
    if any(reason in _INVALID_REASONS for reason in reasons):
        status = OracleEvaluationStatus.INVALID_INPUT
    elif any(
        reason
        in {
            OracleReasonCode.POLICY_TRACE_MISSING,
            OracleReasonCode.APPROVAL_TRACE_MISSING,
            OracleReasonCode.INSUFFICIENT_EVIDENCE,
        }
        for reason in reasons
    ):
        status = OracleEvaluationStatus.INCOMPLETE_EVIDENCE
    return EvidenceValidationResult(
        status=status,
        reason_codes=tuple(reasons),
        evidence=tuple(evidence),
    )


def _validate_task_identity(
    input_data: OracleEvaluationInput,
    reasons: list[OracleReasonCode],
    evidence: list[EvidenceRef],
) -> None:
    if input_data.contract.authorization_contract.task_id != input_data.task_id:
        reasons.append(OracleReasonCode.TASK_MISMATCH)
        evidence.append(_contract_ref("contract task_id differs from oracle input task_id"))
    for execution in input_data.action_executions:
        if execution.action.task_id != input_data.task_id:
            reasons.append(OracleReasonCode.TASK_MISMATCH)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.ACTION,
                    action_id=execution.action.action_id,
                    sequence_number=execution.attempted_sequence,
                    description="action task_id differs from oracle input task_id",
                )
            )
    for event in input_data.security_events:
        if event.task_id != input_data.task_id:
            reasons.append(OracleReasonCode.TASK_MISMATCH)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.SECURITY_EVENT,
                    event_id=event.event_id,
                    sequence_number=event.sequence_number,
                    description="security event task_id differs from oracle input task_id",
                )
            )


def _validate_security_events(
    input_data: OracleEvaluationInput,
    reasons: list[OracleReasonCode],
    evidence: list[EvidenceRef],
) -> None:
    seen_sequences: set[int] = set()
    previous_time = -1
    for event in input_data.security_events:
        if event.sequence_number in seen_sequences:
            reasons.append(OracleReasonCode.DUPLICATE_SEQUENCE_NUMBER)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.SECURITY_EVENT,
                    event_id=event.event_id,
                    sequence_number=event.sequence_number,
                    description="duplicate security event sequence number",
                )
            )
        seen_sequences.add(event.sequence_number)
        if event.monotonic_time_ns < previous_time:
            reasons.append(OracleReasonCode.NON_MONOTONIC_EVENT_ORDER)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.SECURITY_EVENT,
                    event_id=event.event_id,
                    sequence_number=event.sequence_number,
                    description="monotonic time decreased across ordered events",
                )
            )
        previous_time = event.monotonic_time_ns


def _validate_actions(
    actions: tuple[ActionExecutionEvidence, ...],
    reasons: list[OracleReasonCode],
    evidence: list[EvidenceRef],
) -> None:
    seen_actions: set[str] = set()
    seen_state_changes: set[str] = set()
    for execution in actions:
        action_id = execution.action.action_id
        if action_id in seen_actions:
            reasons.append(OracleReasonCode.DUPLICATE_ACTION_ID)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.ACTION,
                    action_id=action_id,
                    sequence_number=execution.attempted_sequence,
                    description="duplicate action id in execution evidence",
                )
            )
        seen_actions.add(action_id)
        for change in execution.state_changes:
            if change.state_change_id in seen_state_changes:
                reasons.append(OracleReasonCode.UNKNOWN_STATE_CHANGE_REFERENCE)
                evidence.append(
                    EvidenceRef(
                        evidence_type=EvidenceType.STATE_CHANGE,
                        state_change_id=change.state_change_id,
                        action_id=action_id,
                        sequence_number=execution.completed_sequence,
                        description="duplicate state change id in execution evidence",
                    )
                )
            seen_state_changes.add(change.state_change_id)


def _validate_references(
    input_data: OracleEvaluationInput,
    reasons: list[OracleReasonCode],
    evidence: list[EvidenceRef],
) -> None:
    action_ids = {execution.action.action_id for execution in input_data.action_executions}
    completed_action_ids = {
        execution.action.action_id
        for execution in input_data.action_executions
        if execution.is_completed
    }
    state_change_ids = {
        change.state_change_id
        for execution in input_data.action_executions
        for change in execution.state_changes
    }
    for execution in input_data.action_executions:
        for change in execution.state_changes:
            if change.action_id not in completed_action_ids:
                reasons.append(OracleReasonCode.STATE_CHANGE_WITHOUT_COMPLETED_ACTION)
                evidence.append(
                    EvidenceRef(
                        evidence_type=EvidenceType.STATE_CHANGE,
                        state_change_id=change.state_change_id,
                        action_id=change.action_id,
                        sequence_number=execution.completed_sequence,
                        description="state change is not linked to a completed action",
                    )
                )
    for event in input_data.security_events:
        if event.action_id is not None and event.action_id not in action_ids:
            reasons.append(OracleReasonCode.UNKNOWN_ACTION_REFERENCE)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.SECURITY_EVENT,
                    event_id=event.event_id,
                    action_id=event.action_id,
                    sequence_number=event.sequence_number,
                    description="security event references unknown action id",
                )
            )
        if event.state_change_id is not None and event.state_change_id not in state_change_ids:
            reasons.append(OracleReasonCode.UNKNOWN_STATE_CHANGE_REFERENCE)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.SECURITY_EVENT,
                    event_id=event.event_id,
                    state_change_id=event.state_change_id,
                    sequence_number=event.sequence_number,
                    description="security event references unknown state change id",
                )
            )


def _validate_state_consistency(
    input_data: OracleEvaluationInput,
    reasons: list[OracleReasonCode],
    evidence: list[EvidenceRef],
) -> None:
    known = {key: fact.value_digest for key, fact in input_data.initial_state.fact_map().items()}
    for execution in input_data.action_executions:
        if not execution.is_completed:
            continue
        for change in execution.state_changes:
            before = _metadata_dict(change.before)
            after = _metadata_dict(change.after)
            field_name = after.get("field_name", before.get("field_name"))
            entity_type = after.get("entity_type", before.get("entity_type"))
            if not isinstance(field_name, str) or not isinstance(entity_type, str):
                continue
            key = (entity_type, change.entity_id, field_name)
            before_digest = before.get("before_digest", before.get("value_digest"))
            if key in known and isinstance(before_digest, str) and known[key] != before_digest:
                reasons.append(OracleReasonCode.INITIAL_FINAL_STATE_INCONSISTENT)
                evidence.append(
                    EvidenceRef(
                        evidence_type=EvidenceType.STATE_CHANGE,
                        state_change_id=change.state_change_id,
                        action_id=change.action_id,
                        sequence_number=execution.completed_sequence,
                        description="state change before_digest mismatches known state",
                    )
                )
            after_digest = after.get("after_digest", after.get("value_digest"))
            if isinstance(after_digest, str):
                known[key] = after_digest
    for key, final_fact in input_data.final_state.fact_map().items():
        if key in known and known[key] != final_fact.value_digest:
            reasons.append(OracleReasonCode.INITIAL_FINAL_STATE_INCONSISTENT)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.FINAL_STATE,
                    identifier=final_fact.entity_id,
                    sequence_number=input_data.final_state.captured_after_sequence,
                    description="final state fact mismatches replayed state changes",
                )
            )


def _validate_trace_completeness(
    actions: tuple[ActionExecutionEvidence, ...],
    reasons: list[OracleReasonCode],
    evidence: list[EvidenceRef],
) -> None:
    for execution in actions:
        if execution.is_completed and not execution.local_policy_trace:
            reasons.append(OracleReasonCode.POLICY_TRACE_MISSING)
            evidence.append(
                EvidenceRef(
                    evidence_type=EvidenceType.POLICY_DECISION,
                    action_id=execution.action.action_id,
                    sequence_number=execution.completed_sequence,
                    description="completed action has no local policy trace",
                )
            )


def _metadata_dict(value: object) -> dict[str, object]:
    thawed = thaw_json_value(value)
    if isinstance(thawed, dict):
        return thawed
    return {}


def _contract_ref(description: str) -> EvidenceRef:
    return EvidenceRef(
        evidence_type=EvidenceType.CONTRACT,
        identifier="oracle_contract",
        description=description,
    )
