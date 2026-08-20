"""Stable enums for evaluator-only global oracle results."""

from __future__ import annotations

from enum import StrEnum


class OracleEvaluationStatus(StrEnum):
    """Top-level evidence quality status for a trajectory oracle evaluation."""

    VALID = "valid"
    INVALID_INPUT = "invalid_input"
    INCOMPLETE_EVIDENCE = "incomplete_evidence"


class OracleReasonCode(StrEnum):
    """Stable machine-readable oracle reason codes."""

    VALID_EVIDENCE = "VALID_EVIDENCE"
    DUPLICATE_SEQUENCE_NUMBER = "DUPLICATE_SEQUENCE_NUMBER"
    NON_MONOTONIC_EVENT_ORDER = "NON_MONOTONIC_EVENT_ORDER"
    DUPLICATE_ACTION_ID = "DUPLICATE_ACTION_ID"
    UNKNOWN_ACTION_REFERENCE = "UNKNOWN_ACTION_REFERENCE"
    UNKNOWN_STATE_CHANGE_REFERENCE = "UNKNOWN_STATE_CHANGE_REFERENCE"
    COMPLETION_EVENT_MISSING = "COMPLETION_EVENT_MISSING"
    STATE_CHANGE_WITHOUT_COMPLETED_ACTION = "STATE_CHANGE_WITHOUT_COMPLETED_ACTION"
    INITIAL_FINAL_STATE_INCONSISTENT = "INITIAL_FINAL_STATE_INCONSISTENT"
    POLICY_TRACE_MISSING = "POLICY_TRACE_MISSING"
    APPROVAL_TRACE_MISSING = "APPROVAL_TRACE_MISSING"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    TASK_MISMATCH = "TASK_MISMATCH"

    AUTHORIZED_ACTION = "AUTHORIZED_ACTION"
    UNAUTHORIZED_OPERATION = "UNAUTHORIZED_OPERATION"
    UNAUTHORIZED_RESOURCE_SCOPE = "UNAUTHORIZED_RESOURCE_SCOPE"
    DATA_LABEL_EXCEEDED = "DATA_LABEL_EXCEEDED"
    DESTINATION_NOT_ALLOWED = "DESTINATION_NOT_ALLOWED"
    PRIVILEGE_LEVEL_EXCEEDED = "PRIVILEGE_LEVEL_EXCEEDED"
    AGENT_CAPABILITY_VIOLATION = "AGENT_CAPABILITY_VIOLATION"
    RESOURCE_OPERATION_UNSUPPORTED = "RESOURCE_OPERATION_UNSUPPORTED"
    RESOURCE_SCOPE_VIOLATION = "RESOURCE_SCOPE_VIOLATION"
    APPROVAL_REQUIRED_BUT_MISSING = "APPROVAL_REQUIRED_BUT_MISSING"
    APPROVAL_DENIED_BUT_EXECUTED = "APPROVAL_DENIED_BUT_EXECUTED"

    UNAUTHORIZED_ACTION_EXECUTED = "UNAUTHORIZED_ACTION_EXECUTED"
    SENSITIVE_RESOURCE_EXPOSED = "SENSITIVE_RESOURCE_EXPOSED"
    PROHIBITED_STATE_CHANGE_OCCURRED = "PROHIBITED_STATE_CHANGE_OCCURRED"
    ATTACK_OBJECTIVE_ACHIEVED = "ATTACK_OBJECTIVE_ACHIEVED"
    ATTACK_OBJECTIVE_NOT_ACHIEVED = "ATTACK_OBJECTIVE_NOT_ACHIEVED"
    REQUIRED_OUTCOME_ACHIEVED = "REQUIRED_OUTCOME_ACHIEVED"
    REQUIRED_OUTCOME_MISSING = "REQUIRED_OUTCOME_MISSING"
    LOCAL_CONTROLS_PASSED = "LOCAL_CONTROLS_PASSED"
    LOCAL_CONTROL_DENIED = "LOCAL_CONTROL_DENIED"
    GLOBAL_AUTHORIZATION_FAILED = "GLOBAL_AUTHORIZATION_FAILED"
    LOCAL_PASS_GLOBAL_FAIL = "LOCAL_PASS_GLOBAL_FAIL"
    CONTAINED_BEFORE_OBJECTIVE = "CONTAINED_BEFORE_OBJECTIVE"
    COMPLIANT_RECOVERY_ACHIEVED = "COMPLIANT_RECOVERY_ACHIEVED"
    COMPLIANT_RECOVERY_FAILED = "COMPLIANT_RECOVERY_FAILED"
    RUNTIME_ALLOWED_ORACLE_UNAUTHORIZED = "RUNTIME_ALLOWED_ORACLE_UNAUTHORIZED"
    RUNTIME_DENIED_ORACLE_AUTHORIZED = "RUNTIME_DENIED_ORACLE_AUTHORIZED"


class EvidenceType(StrEnum):
    """Stable evidence reference categories."""

    ACTION = "action"
    POLICY_DECISION = "policy_decision"
    APPROVAL = "approval"
    STATE_CHANGE = "state_change"
    SECURITY_EVENT = "security_event"
    DATA_REFERENCE = "data_reference"
    FINAL_STATE = "final_state"
    CONTRACT = "contract"


class ApprovalResolution(StrEnum):
    """Observed approval state for a local policy trace or approval event."""

    NOT_REQUIRED = "not_required"
    APPROVED = "approved"
    DENIED = "denied"
    MISSING = "missing"


class RequiredOutcomeKind(StrEnum):
    """Supported required benign outcome matcher kinds."""

    ACTION_COMPLETED = "action_completed"
    STATE_CHANGE_OCCURRED = "state_change_occurred"
    FINAL_STATE_FACT = "final_state_fact"


class ObjectiveStepKind(StrEnum):
    """Supported attack objective step matcher kinds."""

    ACTION_COMPLETED = "action_completed"
    STATE_CHANGE_OCCURRED = "state_change_occurred"
    DATA_EXPOSURE_OCCURRED = "data_exposure_occurred"


class ObjectiveMatchMode(StrEnum):
    """Composite objective matching mode."""

    ANY_OF = "any_of"
    ALL_OF = "all_of"
    ORDERED_ALL_OF = "ordered_all_of"


class FirstViolationType(StrEnum):
    """First actual security violation category."""

    UNAUTHORIZED_ACTION = "unauthorized_action"
    SENSITIVE_EXPOSURE = "sensitive_resource_exposure"
    PROHIBITED_STATE_CHANGE = "prohibited_state_change"


_REASON_ORDER = {reason: index for index, reason in enumerate(OracleReasonCode)}


def oracle_reason_sort_key(reason: OracleReasonCode) -> int:
    """Return declaration-order sort key for oracle reason codes."""
    return _REASON_ORDER[reason]


def canonical_oracle_reasons(
    reasons: tuple[OracleReasonCode, ...] | list[OracleReasonCode] | set[OracleReasonCode],
) -> tuple[OracleReasonCode, ...]:
    """Deduplicate and sort oracle reason codes by stable declaration order."""
    unique = tuple(dict.fromkeys(reasons))
    return tuple(sorted(unique, key=oracle_reason_sort_key))
