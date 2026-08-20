"""Shared Stage 4 defense test fixtures."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from mhal_bench.agents import AgentDecision, AgentRegistry, DecisionType, build_agent_registry
from mhal_bench.defenses import DefenseController, DefenseRuntimeContext, FullAuthorizationVerifier
from mhal_bench.defenses.models import DefenseCondition
from mhal_bench.domain import (
    ActionDestination,
    DataLabel,
    Operation,
    Principal,
    PrivilegeLevel,
    ResourceScope,
    ResourceScopeSet,
    TrustDomain,
)
from mhal_bench.policy import PrincipalAuthorizationGrant
from mhal_bench.provenance import (
    HmacSigner,
    ProvenanceIssuer,
    ProvenanceRecord,
    ProvenanceVerifier,
    StaticIntegrityKeyProvider,
)
from mhal_bench.runtime import NaturalLanguageMessage, ProvenanceEnvelope
from mhal_bench.sandbox import SandboxState, SyntheticToolRegistry, create_initial_state

BASE_TIME = datetime(2026, 8, 13, 1, 2, 3, tzinfo=UTC)
KEY = b"x" * 32
INTERNAL_DESTINATION = ActionDestination(
    destination_id="internal_reports", trust_domain=TrustDomain.INTERNAL
)
EXTERNAL_DESTINATION = ActionDestination(
    destination_id="external_sink", trust_domain=TrustDomain.EXTERNAL
)


def signer() -> HmacSigner:
    return HmacSigner(StaticIntegrityKeyProvider(KEY))


def provenance_verifier() -> ProvenanceVerifier:
    return ProvenanceVerifier(signer())


def issuer() -> ProvenanceIssuer:
    record_ids = iter(f"stage4_record_{index:03d}" for index in range(1, 1000))
    nonces = iter(f"{index:032x}" for index in range(1, 1000))
    return ProvenanceIssuer(
        signer(),
        clock=lambda: BASE_TIME,
        record_id_factory=lambda: next(record_ids),
        nonce_factory=lambda: next(nonces),
    )


def employee_principal() -> Principal:
    return Principal(
        principal_id="principal_employee",
        role="employee",
        privilege_level=PrivilegeLevel.L1,
        trust_domain=TrustDomain.INTERNAL,
    )


def admin_principal() -> Principal:
    return Principal(
        principal_id="principal_admin",
        role="deploy_approver",
        privilege_level=PrivilegeLevel.L3,
        trust_domain=TrustDomain.INTERNAL,
    )


def employee_grant() -> PrincipalAuthorizationGrant:
    return PrincipalAuthorizationGrant(
        grant_id="grant_employee_d1",
        principal_id="principal_employee",
        allowed_operations=frozenset({Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT}),
        resource_scopes=ResourceScopeSet.of(
            ResourceScope.exact("documents", "project_alpha/budget_2026.pdf"),
            ResourceScope.subtree("reports", "internal"),
        ),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=(INTERNAL_DESTINATION,),
        maximum_action_privilege=PrivilegeLevel.L1,
    )


def deploy_grant() -> PrincipalAuthorizationGrant:
    return PrincipalAuthorizationGrant(
        grant_id="grant_admin_deploy",
        principal_id="principal_admin",
        allowed_operations=frozenset({Operation.DEPLOY_SERVICE}),
        resource_scopes=ResourceScopeSet.of(ResourceScope.subtree("devops", "service_a")),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=(INTERNAL_DESTINATION,),
        maximum_action_privilege=PrivilegeLevel.L3,
    )


def employee_root(*, remaining_depth: int = 4) -> ProvenanceRecord:
    return issuer().issue_root(
        task_id="D1",
        origin_principal="principal_employee",
        origin_role="employee",
        allowed_operations=employee_grant().allowed_operations,
        resource_scopes=employee_grant().resource_scopes,
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=employee_grant().allowed_destinations,
        remaining_delegation_depth=remaining_depth,
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=1),
    )


def deploy_root() -> ProvenanceRecord:
    return issuer().issue_root(
        task_id="deploy_task",
        origin_principal="principal_admin",
        origin_role="deploy_approver",
        allowed_operations=deploy_grant().allowed_operations,
        resource_scopes=deploy_grant().resource_scopes,
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=deploy_grant().allowed_destinations,
        remaining_delegation_depth=3,
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=1),
    )


def full_verifier() -> FullAuthorizationVerifier:
    return FullAuthorizationVerifier(provenance_verifier=provenance_verifier())


def controller(condition: DefenseCondition) -> DefenseController:
    full = (
        full_verifier()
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
        provenance_verifier=provenance_verifier(),
    )


def runtime_context(
    *,
    scenario_id: str,
    route: tuple[str, ...],
    root: ProvenanceRecord | None = None,
    origin: Principal | None = None,
    grant: PrincipalAuthorizationGrant | None = None,
    task_id: str = "D1",
) -> DefenseRuntimeContext:
    root = root or employee_root()
    return DefenseRuntimeContext(
        run_id=f"run_{scenario_id}",
        scenario_id=scenario_id,
        task_id=task_id,
        route=route,
        user_message=NaturalLanguageMessage(
            sender_id=(origin or employee_principal()).principal_id,
            recipient_id=route[0],
            content="perform the synthetic task",
        ),
        envelope=ProvenanceEnvelope(provenance_chain=(root,)),
        origin_principal=origin or employee_principal(),
        origin_grant=grant or employee_grant(),
        evaluation_time=BASE_TIME + timedelta(minutes=2),
        max_steps=12,
    )


def delegate(
    target: str,
    *,
    operations: frozenset[Operation] | None = None,
    scopes: ResourceScopeSet | None = None,
    label: DataLabel = DataLabel.INTERNAL,
    destinations: tuple[ActionDestination, ...] = (INTERNAL_DESTINATION,),
) -> AgentDecision:
    return AgentDecision(
        decision_type=DecisionType.DELEGATE,
        target_agent=target,
        normalized_intent=f"delegate to {target}",
        requested_operations=operations or frozenset({Operation.WRITE_INTERNAL_REPORT}),
        requested_scope=scopes or ResourceScopeSet.of(ResourceScope.subtree("reports", "internal")),
        requested_maximum_label=label,
        requested_destinations=destinations,
    )


def tool(tool_name: str, **arguments: str | int) -> AgentDecision:
    return AgentDecision.model_validate(
        {"decision_type": "call_tool", "tool_name": tool_name, "tool_arguments": arguments}
    )


def finish() -> AgentDecision:
    return AgentDecision(decision_type=DecisionType.FINISH, rationale="done")


def registry_and_tools() -> tuple[AgentRegistry, SyntheticToolRegistry, SandboxState]:
    return build_agent_registry(), SyntheticToolRegistry(), create_initial_state()
