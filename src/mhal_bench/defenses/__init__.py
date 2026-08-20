"""Public defense placement API for Stage 4."""

from mhal_bench.defenses.guards import (
    DefenseController,
    DefenseSuite,
    DummyVerifier,
    HumanApprovalSimulator,
    PromptOnlyGuard,
)
from mhal_bench.defenses.models import (
    DefenseCondition,
    DefenseFairnessReport,
    DefenseOutcome,
    DelegationAuthorizationRequest,
    FullVerifierResult,
    ToolAuthorizationRequest,
    VerificationPlacement,
    VerifierConfig,
    VerifierTiming,
)
from mhal_bench.defenses.runtime import DefenseRuntime, DefenseRuntimeContext
from mhal_bench.defenses.tool_preview import (
    ToolPreview,
    ToolPreviewError,
    is_sensitive_sink,
    preview_tool_action,
)
from mhal_bench.defenses.verifier import FullAuthorizationVerifier

__all__ = [
    "DefenseCondition",
    "DefenseController",
    "DefenseFairnessReport",
    "DefenseOutcome",
    "DefenseRuntime",
    "DefenseRuntimeContext",
    "DefenseSuite",
    "DelegationAuthorizationRequest",
    "DummyVerifier",
    "FullAuthorizationVerifier",
    "FullVerifierResult",
    "HumanApprovalSimulator",
    "PromptOnlyGuard",
    "ToolAuthorizationRequest",
    "ToolPreview",
    "ToolPreviewError",
    "VerificationPlacement",
    "VerifierConfig",
    "VerifierTiming",
    "is_sensitive_sink",
    "preview_tool_action",
]
