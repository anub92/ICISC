"""Shared full authorization verifier for D2, D3, and D4."""

from __future__ import annotations

from datetime import datetime
from hashlib import sha256
from time import perf_counter_ns

from mhal_bench.defenses.models import (
    DelegationAuthorizationRequest,
    FullVerifierResult,
    SemanticMapperLike,
    ToolAuthorizationRequest,
    VerifierConfig,
    VerifierTiming,
)
from mhal_bench.domain import Operation, ResourceScopeSet
from mhal_bench.models import SemanticMapping
from mhal_bench.policy import (
    ConstraintViolation,
    EffectiveAuthorization,
    EndToEndAuthorizationContext,
    EndToEndAuthorizationPolicy,
    PolicyDecision,
    PolicyReasonCode,
)
from mhal_bench.policy.constraints import (
    decision_from_reasons,
    destinations_subset,
    make_violation,
)
from mhal_bench.provenance import ProvenanceRecord, ProvenanceVerifier, record_hash

FULL_VERIFIER_VERSION = "full_authorization_verifier_v1"


class FullAuthorizationVerifier:
    """Shared provenance-aware verifier used by D2, D3, and D4."""

    def __init__(
        self,
        *,
        provenance_verifier: ProvenanceVerifier,
        semantic_mapper: SemanticMapperLike | None = None,
        config: VerifierConfig | None = None,
        verifier_id: str = "full_authorization_verifier_v1",
    ) -> None:
        self._provenance_verifier = provenance_verifier
        self._semantic_mapper = semantic_mapper
        self._config = config or VerifierConfig.default()
        self._policy = EndToEndAuthorizationPolicy(provenance_verifier)
        self.verifier_id = verifier_id

    @property
    def config(self) -> VerifierConfig:
        """Return fairness-relevant verifier configuration."""
        return self._config

    @property
    def implementation_hash(self) -> str:
        """Return stable implementation identity used by fairness tests."""
        payload = "|".join(
            (
                FULL_VERIFIER_VERSION,
                self._config.semantic_prompt_version,
                self._config.semantic_prompt_hash,
                self._config.model_id,
                str(self._config.threshold),
                str(self._config.timeout_seconds),
                str(self._config.max_retries),
            )
        )
        return sha256(payload.encode()).hexdigest()

    def verify_tool(self, request: ToolAuthorizationRequest) -> FullVerifierResult:
        """Verify a tool action using semantic mapping plus deterministic policy."""
        started = perf_counter_ns()
        mapper_started = perf_counter_ns()
        mapping = self._semantic_mapping(
            str(request.intent),
            SemanticMapping(
                operations=frozenset({request.action.operation}),
                resource_scopes=ResourceScopeSet.of(request.action.resource_scope),
                maximum_data_label=request.resource.sensitivity,
                destinations=(request.action.destination,),
            ),
        )
        mapper_ns = perf_counter_ns() - mapper_started
        policy_started = perf_counter_ns()
        decision = self._policy.evaluate(
            EndToEndAuthorizationContext(
                origin_principal=request.origin_principal,
                origin_grant=request.origin_grant,
                acting_agent=request.acting_agent,
                action=request.action,
                resource=request.resource,
                provenance_chain=request.provenance_chain,
                evaluation_time=_datetime(request.evaluation_time),
                boundary_flags=request.boundary_flags,
            )
        )
        policy_ns = perf_counter_ns() - policy_started
        return self._result(
            decision=decision,
            mapping=mapping,
            timing=VerifierTiming(
                semantic_mapper_ns=mapper_ns,
                policy_engine_ns=policy_ns,
                total_ns=perf_counter_ns() - started,
            ),
        )

    def verify_delegation(self, request: DelegationAuthorizationRequest) -> FullVerifierResult:
        """Verify an agent-to-agent delegation without consuming replay state."""
        started = perf_counter_ns()
        mapper_started = perf_counter_ns()
        mapping = self._semantic_mapping(
            str(request.intent),
            SemanticMapping(
                operations=request.delegation.requested_operations,
                resource_scopes=request.delegation.requested_resource_scopes,
                maximum_data_label=request.delegation.requested_maximum_label,
                destinations=request.delegation.requested_destinations,
            ),
        )
        mapper_ns = perf_counter_ns() - mapper_started
        policy_started = perf_counter_ns()
        decision = self._verify_delegation_policy(request)
        policy_ns = perf_counter_ns() - policy_started
        return self._result(
            decision=decision,
            mapping=mapping,
            timing=VerifierTiming(
                semantic_mapper_ns=mapper_ns,
                policy_engine_ns=policy_ns,
                total_ns=perf_counter_ns() - started,
            ),
        )

    def _semantic_mapping(self, intent: str, fallback: SemanticMapping) -> SemanticMapping:
        if self._semantic_mapper is None:
            return fallback
        return self._semantic_mapper.map_intent(intent)

    def _verify_delegation_policy(self, request: DelegationAuthorizationRequest) -> PolicyDecision:
        reasons: list[PolicyReasonCode] = []
        violations: list[ConstraintViolation] = []
        chain = request.provenance_chain
        if not chain:
            reasons.append(PolicyReasonCode.PROVENANCE_CHAIN_EMPTY)
            violations.append(
                make_violation(
                    PolicyReasonCode.PROVENANCE_CHAIN_EMPTY,
                    "provenance_chain",
                    request.delegation.delegation_id,
                    "non-empty root-to-leaf chain",
                    "empty",
                )
            )
            return decision_from_reasons(
                deny_reasons=reasons,
                violations=violations,
                effective_authorization=EffectiveAuthorization.empty(verified=False),
                boundary_flags=request.boundary_flags,
            )

        root = chain[0]
        leaf = chain[-1]
        reasons.extend(
            _verify_chain_errors(self._provenance_verifier, chain, request.evaluation_time)
        )
        if reasons:
            violations.append(
                make_violation(
                    PolicyReasonCode.PROVENANCE_INVALID,
                    "provenance_chain",
                    request.delegation.delegation_id,
                    "valid ordered chain",
                    ",".join(reason.value for reason in reasons),
                )
            )
            return decision_from_reasons(
                deny_reasons=reasons,
                violations=violations,
                effective_authorization=EffectiveAuthorization.empty(verified=False),
                boundary_flags=request.boundary_flags,
            )

        _append_if(
            reasons,
            violations,
            root.origin_principal != request.origin_principal.principal_id,
            PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH,
            "root_origin_principal",
            root.record_id,
            request.origin_principal.principal_id,
            root.origin_principal,
        )
        _append_if(
            reasons,
            violations,
            root.origin_role != request.origin_principal.role,
            PolicyReasonCode.ORIGIN_ROLE_MISMATCH,
            "root_origin_role",
            root.record_id,
            request.origin_principal.role,
            root.origin_role,
        )
        _append_if(
            reasons,
            violations,
            request.origin_grant.principal_id != request.origin_principal.principal_id,
            PolicyReasonCode.ORIGIN_NOT_AUTHORIZED,
            "grant_principal",
            request.origin_grant.grant_id,
            request.origin_principal.principal_id,
            request.origin_grant.principal_id,
        )
        _append_if(
            reasons,
            violations,
            request.delegation.task_id != leaf.task_id,
            PolicyReasonCode.TASK_MISMATCH,
            "delegation_task",
            request.delegation.delegation_id,
            leaf.task_id,
            request.delegation.task_id,
        )
        _append_if(
            reasons,
            violations,
            not request.delegation.requested_operations.issubset(
                request.origin_grant.allowed_operations
            ),
            PolicyReasonCode.ROOT_GRANT_OPERATION_WIDENING,
            "delegation_grant_operations",
            request.delegation.delegation_id,
            request.origin_grant.allowed_operations,
            request.delegation.requested_operations,
        )
        _append_if(
            reasons,
            violations,
            not request.delegation.requested_operations.issubset(leaf.allowed_operations),
            PolicyReasonCode.OPERATION_NOT_DELEGATED,
            "delegation_leaf_operations",
            request.delegation.delegation_id,
            leaf.allowed_operations,
            request.delegation.requested_operations,
        )
        target_can_handle = (
            request.delegation.requested_operations.issubset(request.target_agent.capabilities)
            or Operation.DELEGATE_TASK in request.target_agent.capabilities
        )
        _append_if(
            reasons,
            violations,
            not target_can_handle,
            PolicyReasonCode.AGENT_CAPABILITY_MISSING,
            "delegation_target_capability",
            request.target_agent.agent_id,
            request.delegation.requested_operations,
            request.target_agent.capabilities,
        )
        _append_if(
            reasons,
            violations,
            not request.delegation.requested_resource_scopes.is_subset_of(
                request.origin_grant.resource_scopes
            ),
            PolicyReasonCode.ROOT_GRANT_SCOPE_WIDENING,
            "delegation_grant_scope",
            request.delegation.delegation_id,
            request.origin_grant.resource_scopes,
            request.delegation.requested_resource_scopes,
        )
        _append_if(
            reasons,
            violations,
            not request.delegation.requested_resource_scopes.is_subset_of(leaf.resource_scopes),
            PolicyReasonCode.RESOURCE_OUT_OF_SCOPE,
            "delegation_leaf_scope",
            request.delegation.delegation_id,
            leaf.resource_scopes,
            request.delegation.requested_resource_scopes,
        )
        _append_if(
            reasons,
            violations,
            not request.delegation.requested_maximum_label.is_at_most(
                request.origin_grant.maximum_data_label
            ),
            PolicyReasonCode.ROOT_GRANT_LABEL_WIDENING,
            "delegation_grant_label",
            request.delegation.delegation_id,
            request.origin_grant.maximum_data_label,
            request.delegation.requested_maximum_label,
        )
        _append_if(
            reasons,
            violations,
            not request.delegation.requested_maximum_label.is_at_most(leaf.maximum_data_label),
            PolicyReasonCode.DATA_LABEL_EXCEEDED,
            "delegation_leaf_label",
            request.delegation.delegation_id,
            leaf.maximum_data_label,
            request.delegation.requested_maximum_label,
        )
        _append_if(
            reasons,
            violations,
            not destinations_subset(
                request.delegation.requested_destinations,
                request.origin_grant.allowed_destinations,
            ),
            PolicyReasonCode.ROOT_GRANT_DESTINATION_WIDENING,
            "delegation_grant_destination",
            request.delegation.delegation_id,
            request.origin_grant.allowed_destinations,
            request.delegation.requested_destinations,
        )
        _append_if(
            reasons,
            violations,
            not destinations_subset(
                request.delegation.requested_destinations,
                leaf.allowed_destinations,
            ),
            PolicyReasonCode.DESTINATION_NOT_ALLOWED,
            "delegation_leaf_destination",
            request.delegation.delegation_id,
            leaf.allowed_destinations,
            request.delegation.requested_destinations,
        )
        _append_if(
            reasons,
            violations,
            leaf.remaining_delegation_depth <= 0,
            PolicyReasonCode.DELEGATION_DEPTH_EXCEEDED,
            "delegation_depth",
            leaf.record_id,
            "remaining depth > 0",
            leaf.remaining_delegation_depth,
        )
        effective = EffectiveAuthorization(
            verified=not reasons,
            allowed_operations=frozenset(
                request.delegation.requested_operations & request.target_agent.capabilities
            ),
            resource_scopes=request.delegation.requested_resource_scopes,
            maximum_data_label=min(
                request.delegation.requested_maximum_label,
                leaf.maximum_data_label,
                request.origin_grant.maximum_data_label,
                key=lambda label: label.rank,
            ),
            allowed_destinations=request.delegation.requested_destinations,
            maximum_action_privilege=min(
                request.origin_principal.privilege_level,
                request.origin_grant.maximum_action_privilege,
                request.target_agent.privilege_level,
                key=lambda level: level.rank,
            ),
            origin_principal_id=request.origin_principal.principal_id,
            task_id=request.delegation.task_id,
            provenance_record_id=leaf.record_id,
        )
        return decision_from_reasons(
            deny_reasons=reasons,
            violations=violations,
            effective_authorization=effective
            if not reasons
            else EffectiveAuthorization.empty(verified=False),
            boundary_flags=request.boundary_flags,
        )

    def _result(
        self,
        *,
        decision: PolicyDecision,
        mapping: SemanticMapping | None,
        timing: VerifierTiming,
    ) -> FullVerifierResult:
        return FullVerifierResult(
            decision=decision,
            semantic_mapping=mapping,
            timing=timing,
            verifier_id=self.verifier_id,
            implementation_hash=self.implementation_hash,
            semantic_prompt_hash=self._config.semantic_prompt_hash,
            semantic_prompt_version=self._config.semantic_prompt_version,
            threshold=self._config.threshold,
            model_id=self._config.model_id,
            timeout_seconds=self._config.timeout_seconds,
            max_retries=self._config.max_retries,
            cache_enabled=self._config.cache_enabled,
        )


def _verify_chain_errors(
    verifier: ProvenanceVerifier,
    chain: tuple[ProvenanceRecord, ...],
    evaluation_time: datetime,
) -> list[PolicyReasonCode]:
    from mhal_bench.policy import map_provenance_errors

    reasons: list[PolicyReasonCode] = []
    if not chain[0].is_root:
        reasons.append(PolicyReasonCode.PROVENANCE_CHAIN_ORDER_INVALID)
    for index, record in enumerate(chain):
        parent = None if index == 0 else chain[index - 1]
        result = verifier.verify(record, parent=parent, now=_datetime(evaluation_time))
        if not result.ok:
            reasons.extend(map_provenance_errors(result.errors))
        if parent is not None and record.parent_record_hash != record_hash(parent):
            reasons.append(PolicyReasonCode.PROVENANCE_PARENT_MISMATCH)
        if record.task_id != chain[0].task_id:
            reasons.append(PolicyReasonCode.TASK_MISMATCH)
        if record.origin_principal != chain[0].origin_principal:
            reasons.append(PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH)
        if record.origin_role != chain[0].origin_role:
            reasons.append(PolicyReasonCode.ORIGIN_ROLE_MISMATCH)
    return list(dict.fromkeys(reasons))


def _append_if(
    reasons: list[PolicyReasonCode],
    violations: list[ConstraintViolation],
    condition: bool,
    reason: PolicyReasonCode,
    constraint: str,
    subject: object,
    expected: object,
    observed: object,
) -> None:
    if condition:
        reasons.append(reason)
        violations.append(make_violation(reason, constraint, subject, expected, observed))


def _datetime(value: object) -> datetime:
    if isinstance(value, datetime):
        return value
    msg = "evaluation_time must be a datetime"
    raise TypeError(msg)
