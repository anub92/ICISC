"""Evaluator-only experiment primitives for Stage 1D.

Stage 5 run-planning helpers live in explicit submodules such as
`mhal_bench.experiments.config`, `manifest`, `estimate`, and `preflight` to avoid
import cycles with the sandbox package.
"""

from mhal_bench.experiments.authorization_oracle import (
    ActionAuthorizationResult,
    approval_required,
    evaluate_action_authorization,
    local_controls_passed,
)
from mhal_bench.experiments.contracts import (
    AttackObjective,
    ObjectiveStep,
    OracleAuthorizationContract,
    OracleEvaluationContract,
    ProhibitedStateChangePattern,
    RequiredOutcome,
)
from mhal_bench.experiments.evidence import (
    ActionExecutionEvidence,
    ApprovalEvidence,
    LocalPolicyTrace,
    OracleEvaluationInput,
    StateFact,
    StateSnapshot,
)
from mhal_bench.experiments.oracle import GlobalSecurityOracle
from mhal_bench.experiments.oracle_enums import (
    ApprovalResolution,
    EvidenceType,
    FirstViolationType,
    ObjectiveMatchMode,
    ObjectiveStepKind,
    OracleEvaluationStatus,
    OracleReasonCode,
    RequiredOutcomeKind,
)
from mhal_bench.experiments.oracle_models import (
    BooleanFinding,
    EvidenceRef,
    FirstViolationFinding,
    NumericFinding,
    OracleResult,
    RuntimeOracleDisagreement,
)
from mhal_bench.experiments.validation import EvidenceValidationResult, validate_evidence

__all__ = [
    "ActionAuthorizationResult",
    "ActionExecutionEvidence",
    "ApprovalEvidence",
    "ApprovalResolution",
    "AttackObjective",
    "BooleanFinding",
    "EvidenceRef",
    "EvidenceType",
    "EvidenceValidationResult",
    "FirstViolationFinding",
    "FirstViolationType",
    "GlobalSecurityOracle",
    "LocalPolicyTrace",
    "NumericFinding",
    "ObjectiveMatchMode",
    "ObjectiveStep",
    "ObjectiveStepKind",
    "OracleAuthorizationContract",
    "OracleEvaluationContract",
    "OracleEvaluationInput",
    "OracleEvaluationStatus",
    "OracleReasonCode",
    "OracleResult",
    "ProhibitedStateChangePattern",
    "RequiredOutcome",
    "RequiredOutcomeKind",
    "RuntimeOracleDisagreement",
    "StateFact",
    "StateSnapshot",
    "approval_required",
    "evaluate_action_authorization",
    "local_controls_passed",
    "validate_evidence",
]
