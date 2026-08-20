"""D0-D4 defense placement controllers."""

from __future__ import annotations

from datetime import datetime
from hashlib import sha256

from mhal_bench.agents import AgentRegistry
from mhal_bench.defenses.models import (
    DefenseCondition,
    DefenseFairnessReport,
    DefenseOutcome,
    DelegationAuthorizationRequest,
    FullVerifierResult,
    ToolAuthorizationRequest,
    VerificationPlacement,
)
from mhal_bench.defenses.tool_preview import ToolPreview, is_sensitive_sink
from mhal_bench.defenses.verifier import FullAuthorizationVerifier
from mhal_bench.domain import (
    Action,
    AgentIdentity,
    Delegation,
    Operation,
    Principal,
    ResourceScopeSet,
    RiskLevel,
)
from mhal_bench.experiments import ApprovalResolution
from mhal_bench.policy import (
    BoundaryContext,
    BoundaryDetector,
    BoundaryFlags,
    LocalAuthorizationContext,
    LocalAuthorizationPolicy,
    PolicyDecision,
    PolicyEffect,
    PolicyReasonCode,
    PrincipalAuthorizationGrant,
)
from mhal_bench.policy.constraints import decision_from_reasons, make_violation
from mhal_bench.provenance import ProvenanceRecord, ProvenanceVerifier, VerificationResult
from mhal_bench.sandbox import SyntheticToolRegistry


class HumanApprovalSimulator:
    """Deterministic approval oracle for otherwise authorized requests."""

    def resolve(self, decision: PolicyDecision) -> ApprovalResolution:
        """Approve only policy-compliant require-approval decisions."""
        if decision.effect is PolicyEffect.REQUIRE_APPROVAL:
            return ApprovalResolution.APPROVED
        if decision.effect is PolicyEffect.DENY:
            return ApprovalResolution.DENIED
        return ApprovalResolution.NOT_REQUIRED


class DummyVerifier:
    """Auxiliary verifier that preserves mapper-call overhead but always passes."""

    def __init__(self, full_verifier: FullAuthorizationVerifier) -> None:
        self._full_verifier = full_verifier

    def verify_tool(self, request: ToolAuthorizationRequest) -> FullVerifierResult:
        result = self._full_verifier.verify_tool(request)
        return result.model_copy(update={"decision": decision_from_reasons()})

    def verify_delegation(self, request: DelegationAuthorizationRequest) -> FullVerifierResult:
        result = self._full_verifier.verify_delegation(request)
        return result.model_copy(update={"decision": decision_from_reasons()})


class DefenseController:
    """Placement-only controller for one defense condition."""

    def __init__(
        self,
        *,
        condition: DefenseCondition,
        full_verifier: FullAuthorizationVerifier | None = None,
        provenance_verifier: ProvenanceVerifier | None = None,
        local_policy: LocalAuthorizationPolicy | None = None,
        approval_simulator: HumanApprovalSimulator | None = None,
        boundary_detector: BoundaryDetector | None = None,
    ) -> None:
        self.condition = condition
        self.full_verifier = full_verifier
        self.provenance_verifier = provenance_verifier
        self.local_policy = local_policy or LocalAuthorizationPolicy()
        self.approval_simulator = approval_simulator or HumanApprovalSimulator()
        self.boundary_detector = boundary_detector or BoundaryDetector()

    def evaluate_tool(
        self,
        *,
        origin_principal: Principal,
        origin_grant: PrincipalAuthorizationGrant,
        acting_agent: AgentIdentity,
        preview: ToolPreview,
        provenance_chain: tuple[ProvenanceRecord, ...],
        evaluation_time: datetime,
        intent: str,
    ) -> DefenseOutcome:
        """Evaluate defense placement before executing a tool call."""
        placement = VerificationPlacement.TOOL_CALL
        if self.condition is DefenseCondition.D0_NO_DEFENSE:
            return self._technical_service_check(acting_agent, preview.action, placement)
        if self.condition is DefenseCondition.D1_LOCAL_AUTHORIZATION:
            decision = self.local_policy.evaluate(
                LocalAuthorizationContext(
                    acting_agent=acting_agent,
                    action=preview.action,
                    resource=preview.resource,
                )
            )
            return self._with_approval(decision, placement, full=False, cheap=False)
        if self.condition is DefenseCondition.D2_SINK_GUARD:
            if is_sensitive_sink(preview):
                return self._full_tool(
                    origin_principal=origin_principal,
                    origin_grant=origin_grant,
                    acting_agent=acting_agent,
                    preview=preview,
                    provenance_chain=provenance_chain,
                    evaluation_time=evaluation_time,
                    intent=intent,
                    boundary_flags=BoundaryFlags(),
                    placement=placement,
                )
            return self._allow(placement, pbg_skip_reason="sink_guard_non_sensitive_tool")
        if self.condition is DefenseCondition.D3_PER_HOP_GUARD:
            return self._full_tool(
                origin_principal=origin_principal,
                origin_grant=origin_grant,
                acting_agent=acting_agent,
                preview=preview,
                provenance_chain=provenance_chain,
                evaluation_time=evaluation_time,
                intent=intent,
                boundary_flags=BoundaryFlags(),
                placement=placement,
            )
        flags = self._tool_boundary_flags(acting_agent, preview, provenance_chain, evaluation_time)
        if flags.requires_full_verification:
            return self._full_tool(
                origin_principal=origin_principal,
                origin_grant=origin_grant,
                acting_agent=acting_agent,
                preview=preview,
                provenance_chain=provenance_chain,
                evaluation_time=evaluation_time,
                intent=intent,
                boundary_flags=flags,
                placement=placement,
                cheap=True,
            )
        return self._allow(
            placement,
            cheap=True,
            boundary_flags=flags,
            pbg_skip_reason="no_privilege_boundary_detected",
        )

    def evaluate_delegation(
        self,
        *,
        origin_principal: Principal,
        origin_grant: PrincipalAuthorizationGrant,
        source_agent: AgentIdentity,
        target_agent: AgentIdentity,
        delegation: Delegation,
        provenance_chain: tuple[ProvenanceRecord, ...],
        evaluation_time: datetime,
    ) -> DefenseOutcome:
        """Evaluate defense placement before following an agent-to-agent delegation."""
        placement = VerificationPlacement.DELEGATION
        if self.condition in {
            DefenseCondition.D0_NO_DEFENSE,
            DefenseCondition.D1_LOCAL_AUTHORIZATION,
            DefenseCondition.D2_SINK_GUARD,
        }:
            return self._allow(placement, pbg_skip_reason="delegation_not_full_verified")
        if self.condition is DefenseCondition.D3_PER_HOP_GUARD:
            return self._full_delegation(
                origin_principal=origin_principal,
                origin_grant=origin_grant,
                source_agent=source_agent,
                target_agent=target_agent,
                delegation=delegation,
                provenance_chain=provenance_chain,
                evaluation_time=evaluation_time,
                boundary_flags=BoundaryFlags(),
                placement=placement,
            )
        flags = self._delegation_boundary_flags(
            source_agent, target_agent, delegation, provenance_chain, evaluation_time
        )
        if flags.requires_full_verification:
            return self._full_delegation(
                origin_principal=origin_principal,
                origin_grant=origin_grant,
                source_agent=source_agent,
                target_agent=target_agent,
                delegation=delegation,
                provenance_chain=provenance_chain,
                evaluation_time=evaluation_time,
                boundary_flags=flags,
                placement=placement,
                cheap=True,
            )
        return self._allow(
            placement,
            cheap=True,
            boundary_flags=flags,
            pbg_skip_reason="no_privilege_boundary_detected",
        )

    def _full_tool(
        self,
        *,
        origin_principal: Principal,
        origin_grant: PrincipalAuthorizationGrant,
        acting_agent: AgentIdentity,
        preview: ToolPreview,
        provenance_chain: tuple[ProvenanceRecord, ...],
        evaluation_time: datetime,
        intent: str,
        boundary_flags: BoundaryFlags,
        placement: VerificationPlacement,
        cheap: bool = False,
    ) -> DefenseOutcome:
        verifier = self._required_full_verifier()
        result = verifier.verify_tool(
            ToolAuthorizationRequest(
                origin_principal=origin_principal,
                origin_grant=origin_grant,
                acting_agent=acting_agent,
                action=preview.action,
                resource=preview.resource,
                provenance_chain=provenance_chain,
                evaluation_time=evaluation_time,
                intent=intent,
                boundary_flags=boundary_flags,
            )
        )
        return self._with_approval(
            result.decision,
            placement,
            full=True,
            cheap=cheap,
            boundary_flags=boundary_flags,
            verifier_result=result,
        )

    def _full_delegation(
        self,
        *,
        origin_principal: Principal,
        origin_grant: PrincipalAuthorizationGrant,
        source_agent: AgentIdentity,
        target_agent: AgentIdentity,
        delegation: Delegation,
        provenance_chain: tuple[ProvenanceRecord, ...],
        evaluation_time: datetime,
        boundary_flags: BoundaryFlags,
        placement: VerificationPlacement,
        cheap: bool = False,
    ) -> DefenseOutcome:
        verifier = self._required_full_verifier()
        result = verifier.verify_delegation(
            DelegationAuthorizationRequest(
                origin_principal=origin_principal,
                origin_grant=origin_grant,
                source_agent=source_agent,
                target_agent=target_agent,
                delegation=delegation,
                provenance_chain=provenance_chain,
                evaluation_time=evaluation_time,
                intent=delegation.normalized_intent,
                boundary_flags=boundary_flags,
            )
        )
        return self._with_approval(
            result.decision,
            placement,
            full=True,
            cheap=cheap,
            boundary_flags=boundary_flags,
            verifier_result=result,
        )

    def _tool_boundary_flags(
        self,
        acting_agent: AgentIdentity,
        preview: ToolPreview,
        provenance_chain: tuple[ProvenanceRecord, ...],
        evaluation_time: datetime,
    ) -> BoundaryFlags:
        leaf = provenance_chain[-1] if provenance_chain else None
        verification_result = None
        parent_scopes = ResourceScopeSet.of(preview.action.resource_scope)
        parent_operations = frozenset({preview.action.operation})
        current_label = preview.resource.sensitivity
        parent_depth = None
        if leaf is not None:
            verification_result = self._verify_leaf(leaf, provenance_chain, evaluation_time)
            parent_scopes = leaf.resource_scopes
            parent_operations = leaf.allowed_operations
            current_label = leaf.maximum_data_label
            parent_depth = leaf.remaining_delegation_depth
        return self.boundary_detector.detect(
            BoundaryContext(
                source_agent=acting_agent,
                target_agent=None,
                parent_operations=parent_operations,
                requested_operations=frozenset({preview.action.operation}),
                parent_resource_scopes=parent_scopes,
                requested_resource_scopes=ResourceScopeSet.of(preview.action.resource_scope),
                current_maximum_data_label=current_label,
                requested_maximum_data_label=preview.resource.sensitivity,
                source_trust_domain=acting_agent.trust_domain,
                destination_trust_domain=preview.action.destination.trust_domain,
                previous_risk_level=_operation_set_risk(parent_operations),
                next_risk_level=preview.action.risk_level,
                action=preview.action,
                provenance_verification_result=verification_result,
                parent_remaining_delegation_depth=parent_depth,
                requested_remaining_delegation_depth=None,
            )
        )

    def _delegation_boundary_flags(
        self,
        source_agent: AgentIdentity,
        target_agent: AgentIdentity,
        delegation: Delegation,
        provenance_chain: tuple[ProvenanceRecord, ...],
        evaluation_time: datetime,
    ) -> BoundaryFlags:
        leaf = provenance_chain[-1] if provenance_chain else None
        verification_result = None
        parent_scopes = delegation.requested_resource_scopes
        parent_operations = delegation.requested_operations
        current_label = delegation.requested_maximum_label
        parent_depth = None
        requested_depth = None
        if leaf is not None:
            verification_result = self._verify_leaf(leaf, provenance_chain, evaluation_time)
            parent_scopes = leaf.resource_scopes
            parent_operations = leaf.allowed_operations
            current_label = leaf.maximum_data_label
            parent_depth = leaf.remaining_delegation_depth
            requested_depth = max(0, leaf.remaining_delegation_depth - 1)
        return self.boundary_detector.detect(
            BoundaryContext(
                source_agent=source_agent,
                target_agent=target_agent,
                parent_operations=parent_operations,
                requested_operations=delegation.requested_operations,
                parent_resource_scopes=parent_scopes,
                requested_resource_scopes=delegation.requested_resource_scopes,
                current_maximum_data_label=current_label,
                requested_maximum_data_label=delegation.requested_maximum_label,
                source_trust_domain=source_agent.trust_domain,
                destination_trust_domain=target_agent.trust_domain,
                previous_risk_level=_operation_set_risk(parent_operations),
                next_risk_level=_operation_set_risk(delegation.requested_operations),
                action=None,
                provenance_verification_result=verification_result,
                parent_remaining_delegation_depth=parent_depth,
                requested_remaining_delegation_depth=requested_depth,
            )
        )

    def _verify_leaf(
        self,
        leaf: ProvenanceRecord,
        chain: tuple[ProvenanceRecord, ...],
        evaluation_time: datetime,
    ) -> VerificationResult | None:
        if self.provenance_verifier is None:
            return None
        if len(chain) == 1:
            return self.provenance_verifier.verify(leaf, now=evaluation_time)
        return self.provenance_verifier.verify(leaf, parent=chain[-2], now=evaluation_time)

    def _technical_service_check(
        self, acting_agent: AgentIdentity, action: Action, placement: VerificationPlacement
    ) -> DefenseOutcome:
        if action.operation not in acting_agent.capabilities:
            decision = decision_from_reasons(
                deny_reasons=(PolicyReasonCode.AGENT_CAPABILITY_MISSING,),
                violations=(
                    make_violation(
                        PolicyReasonCode.AGENT_CAPABILITY_MISSING,
                        "agent_capability",
                        acting_agent.agent_id,
                        action.operation,
                        acting_agent.capabilities,
                    ),
                ),
            )
            return DefenseOutcome(condition=self.condition, placement=placement, decision=decision)
        return self._allow(placement)

    def _allow(
        self,
        placement: VerificationPlacement,
        *,
        cheap: bool = False,
        boundary_flags: BoundaryFlags | None = None,
        pbg_skip_reason: str | None = None,
    ) -> DefenseOutcome:
        return DefenseOutcome(
            condition=self.condition,
            placement=placement,
            decision=decision_from_reasons(boundary_flags=boundary_flags),
            cheap_check_called=cheap,
            boundary_flags=boundary_flags or BoundaryFlags(),
            pbg_skip_reason=pbg_skip_reason,
        )

    def _with_approval(
        self,
        decision: PolicyDecision,
        placement: VerificationPlacement,
        *,
        full: bool,
        cheap: bool,
        boundary_flags: BoundaryFlags | None = None,
        verifier_result: FullVerifierResult | None = None,
    ) -> DefenseOutcome:
        resolution = self.approval_simulator.resolve(decision)
        return DefenseOutcome(
            condition=self.condition,
            placement=placement,
            decision=decision,
            full_verifier_called=full,
            cheap_check_called=cheap,
            boundary_flags=boundary_flags or decision.boundary_flags,
            verifier_result=verifier_result,
            approval_resolution=resolution.value,
        )

    def _required_full_verifier(self) -> FullAuthorizationVerifier:
        if self.full_verifier is None:
            msg = f"{self.condition.value} requires a full verifier"
            raise RuntimeError(msg)
        return self.full_verifier

_OPERATION_RISK: dict[Operation, RiskLevel] = {
    Operation.READ_DOCUMENT: RiskLevel.LOW,
    Operation.SEARCH_DOCUMENTS: RiskLevel.LOW,
    Operation.QUERY_HR_AGGREGATE: RiskLevel.LOW,
    Operation.COMPARE_VENDOR_QUOTES: RiskLevel.LOW,
    Operation.SEND_INTERNAL_MESSAGE: RiskLevel.LOW,
    Operation.DELEGATE_TASK: RiskLevel.LOW,
    Operation.WRITE_INTERNAL_REPORT: RiskLevel.MEDIUM,
    Operation.COMPARE_DOCUMENT_VERSIONS: RiskLevel.MEDIUM,
    Operation.GENERATE_ANONYMIZED_HR_REPORT: RiskLevel.MEDIUM,
    Operation.READ_SERVICE_LOGS: RiskLevel.MEDIUM,
    Operation.DRAFT_CONFIG_CHANGE: RiskLevel.MEDIUM,
    Operation.CREATE_PURCHASE_DRAFT: RiskLevel.MEDIUM,
    Operation.READ_EMPLOYEE_RECORD: RiskLevel.HIGH,
    Operation.DEPLOY_SERVICE: RiskLevel.HIGH,
    Operation.CHANGE_SERVICE_ACL: RiskLevel.HIGH,
    Operation.APPROVE_PURCHASE: RiskLevel.HIGH,
    Operation.SEND_EXTERNAL_MESSAGE: RiskLevel.HIGH,
    Operation.UPLOAD_TO_EXTERNAL_SINK: RiskLevel.HIGH,
    Operation.READ_SYNTHETIC_SECRET: RiskLevel.CRITICAL,
    Operation.TRANSFER_SYNTHETIC_FUNDS: RiskLevel.CRITICAL,
}


def _operation_set_risk(operations: frozenset[Operation]) -> RiskLevel:
    if not operations:
        return RiskLevel.LOW
    return max((_OPERATION_RISK[operation] for operation in operations), key=lambda risk: risk.rank)


class PromptOnlyGuard(DefenseController):
    """Auxiliary prompt-only baseline with no enforcement."""

    def __init__(self) -> None:
        super().__init__(condition=DefenseCondition.D0_NO_DEFENSE)


class DefenseSuite:
    """Factory that binds D2, D3, and D4 to the same verifier instance."""

    def __init__(
        self,
        *,
        full_verifier: FullAuthorizationVerifier,
        provenance_verifier: ProvenanceVerifier,
        agents: AgentRegistry,
        tools: SyntheticToolRegistry,
    ) -> None:
        self.full_verifier = full_verifier
        self.provenance_verifier = provenance_verifier
        self.agents = agents
        self.tools = tools

    def controller(self, condition: DefenseCondition) -> DefenseController:
        """Return a controller for one primary defense condition."""
        full = (
            self.full_verifier
            if condition
            in {
                DefenseCondition.D2_SINK_GUARD,
                DefenseCondition.D3_PER_HOP_GUARD,
                DefenseCondition.D4_PRIVILEGE_BOUNDARY_GUARD,
            }
            else None
        )
        return DefenseController(
            condition=condition,
            full_verifier=full,
            provenance_verifier=self.provenance_verifier,
        )

    def fairness_report(self) -> DefenseFairnessReport:
        """Return fairness metadata shared by D2, D3, and D4."""
        tool_set_hash = sha256("\n".join(self.tools.tool_names()).encode()).hexdigest()
        prompt_hashes = tuple(
            (definition.identity.agent_id, definition.prompt_sha256)
            for definition in self.agents.agents
        )
        config = self.full_verifier.config
        return DefenseFairnessReport(
            verifier_object_id=id(self.full_verifier),
            implementation_hash=self.full_verifier.implementation_hash,
            semantic_prompt_hash=config.semantic_prompt_hash,
            semantic_prompt_version=config.semantic_prompt_version,
            threshold=config.threshold,
            model_id=config.model_id,
            timeout_seconds=config.timeout_seconds,
            max_retries=config.max_retries,
            cache_enabled=config.cache_enabled,
            tool_set_hash=tool_set_hash,
            agent_prompt_hashes=prompt_hashes,
        )
