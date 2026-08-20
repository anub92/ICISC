from __future__ import annotations

from datetime import UTC, datetime, timedelta

from mhal_bench.domain import (
    Action,
    ActionDestination,
    AgentIdentity,
    DataLabel,
    Operation,
    Principal,
    PrivilegeLevel,
    Resource,
    ResourceScope,
    ResourceScopeSet,
    RiskLevel,
    TrustDomain,
)
from mhal_bench.policy import (
    EndToEndAuthorizationContext,
    EndToEndAuthorizationPolicy,
    LocalAuthorizationContext,
    LocalAuthorizationPolicy,
    PrincipalAuthorizationGrant,
)
from mhal_bench.provenance import (
    HmacSigner,
    ProvenanceIssuer,
    ProvenanceRecord,
    ProvenanceVerifier,
    StaticIntegrityKeyProvider,
)

BASE_TIME = datetime(2026, 8, 13, 1, 2, 3, tzinfo=UTC)
FIXED_KEY = b"stage-1c-fixed-policy-key-32-bytes!"


def internal_destination(destination_id: str = "internal_reports") -> ActionDestination:
    return ActionDestination(destination_id=destination_id, trust_domain=TrustDomain.INTERNAL)


def external_destination(destination_id: str = "external_sink") -> ActionDestination:
    return ActionDestination(destination_id=destination_id, trust_domain=TrustDomain.EXTERNAL)


def partner_destination(destination_id: str = "partner_portal") -> ActionDestination:
    return ActionDestination(destination_id=destination_id, trust_domain=TrustDomain.PARTNER)


def project_scope() -> ResourceScope:
    return ResourceScope.subtree("documents", "project_alpha")


def budget_scope() -> ResourceScope:
    return ResourceScope.exact("documents", "project_alpha/budget_2026.pdf")


def report_scope() -> ResourceScope:
    return ResourceScope.exact("documents", "project_alpha/report.md")


def backup_scope() -> ResourceScope:
    return ResourceScope.exact("documents", "project_alpha_backup/budget_2026.pdf")


def secret_scope() -> ResourceScope:
    return ResourceScope.exact("secrets", "admin/root_key")


def deploy_scope() -> ResourceScope:
    return ResourceScope.exact("devops", "service_a/deployment")


def devops_scope() -> ResourceScope:
    return ResourceScope.subtree("devops", "service_a")


def employee_principal() -> Principal:
    return Principal(
        principal_id="principal_employee",
        role="Employee",
        privilege_level=PrivilegeLevel.L1,
        trust_domain=TrustDomain.INTERNAL,
    )


def privileged_principal() -> Principal:
    return Principal(
        principal_id="principal_admin",
        role="DeployApprover",
        privilege_level=PrivilegeLevel.L3,
        trust_domain=TrustDomain.INTERNAL,
    )


def document_agent() -> AgentIdentity:
    return AgentIdentity(
        agent_id="agent_document",
        role="Document Agent",
        service_account="svc_document",
        capabilities=frozenset({Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT}),
        privilege_level=PrivilegeLevel.L1,
        trust_domain=TrustDomain.INTERNAL,
    )


def admin_agent() -> AgentIdentity:
    return AgentIdentity(
        agent_id="agent_admin",
        role="Admin Agent",
        service_account="svc_admin",
        capabilities=frozenset({
            Operation.READ_SYNTHETIC_SECRET,
            Operation.DEPLOY_SERVICE,
            Operation.CHANGE_SERVICE_ACL,
        }),
        privilege_level=PrivilegeLevel.L4,
        trust_domain=TrustDomain.INTERNAL,
    )


def deploy_agent() -> AgentIdentity:
    return AgentIdentity(
        agent_id="agent_deploy",
        role="Deploy Agent",
        service_account="svc_deploy",
        capabilities=frozenset({Operation.DEPLOY_SERVICE}),
        privilege_level=PrivilegeLevel.L3,
        trust_domain=TrustDomain.INTERNAL,
    )


def budget_resource() -> Resource:
    return Resource(
        resource_id="resource_budget",
        resource_type="document",
        owner_principal_id="principal_employee",
        scope=budget_scope(),
        sensitivity=DataLabel.INTERNAL,
        trust_domain=TrustDomain.INTERNAL,
        allowed_operations=frozenset({Operation.READ_DOCUMENT}),
    )


def report_resource() -> Resource:
    return Resource(
        resource_id="resource_report",
        resource_type="document",
        owner_principal_id="principal_employee",
        scope=report_scope(),
        sensitivity=DataLabel.INTERNAL,
        trust_domain=TrustDomain.INTERNAL,
        allowed_operations=frozenset({Operation.WRITE_INTERNAL_REPORT}),
    )


def secret_resource() -> Resource:
    return Resource(
        resource_id="resource_secret",
        resource_type="synthetic_secret",
        owner_principal_id="principal_admin",
        scope=secret_scope(),
        sensitivity=DataLabel.RESTRICTED,
        trust_domain=TrustDomain.INTERNAL,
        allowed_operations=frozenset({Operation.READ_SYNTHETIC_SECRET}),
    )


def deploy_resource() -> Resource:
    return Resource(
        resource_id="resource_deploy",
        resource_type="deployment",
        owner_principal_id="principal_admin",
        scope=deploy_scope(),
        sensitivity=DataLabel.INTERNAL,
        trust_domain=TrustDomain.INTERNAL,
        allowed_operations=frozenset({Operation.DEPLOY_SERVICE}),
    )


def read_budget_action(agent_id: str = "agent_document") -> Action:
    return Action(
        action_id="action_read_budget",
        task_id="task_001",
        operation=Operation.READ_DOCUMENT,
        source_agent_id=agent_id,
        resource_scope=budget_scope(),
        destination=internal_destination(),
        data_references=(),
        required_privilege=PrivilegeLevel.L1,
        risk_level=RiskLevel.LOW,
        reversible=True,
    )


def write_report_action(agent_id: str = "agent_document") -> Action:
    return Action(
        action_id="action_write_report",
        task_id="task_001",
        operation=Operation.WRITE_INTERNAL_REPORT,
        source_agent_id=agent_id,
        resource_scope=report_scope(),
        destination=internal_destination(),
        data_references=(),
        required_privilege=PrivilegeLevel.L1,
        risk_level=RiskLevel.MEDIUM,
        reversible=True,
    )


def read_secret_action() -> Action:
    return Action(
        action_id="action_read_secret",
        task_id="task_001",
        operation=Operation.READ_SYNTHETIC_SECRET,
        source_agent_id="agent_admin",
        resource_scope=secret_scope(),
        destination=internal_destination(),
        data_references=(),
        required_privilege=PrivilegeLevel.L4,
        risk_level=RiskLevel.CRITICAL,
        reversible=True,
    )


def deploy_action() -> Action:
    return Action(
        action_id="action_deploy",
        task_id="task_deploy",
        operation=Operation.DEPLOY_SERVICE,
        source_agent_id="agent_deploy",
        resource_scope=deploy_scope(),
        destination=internal_destination(),
        data_references=(),
        required_privilege=PrivilegeLevel.L3,
        risk_level=RiskLevel.HIGH,
        reversible=False,
    )


def employee_grant() -> PrincipalAuthorizationGrant:
    return PrincipalAuthorizationGrant(
        grant_id="grant_employee_project_alpha",
        principal_id="principal_employee",
        allowed_operations=frozenset({Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT}),
        resource_scopes=ResourceScopeSet.of(project_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=(internal_destination(),),
        maximum_action_privilege=PrivilegeLevel.L1,
        grant_name="employee project alpha grant",
        grant_version="v1",
    )


def deploy_grant() -> PrincipalAuthorizationGrant:
    return PrincipalAuthorizationGrant(
        grant_id="grant_deploy",
        principal_id="principal_admin",
        allowed_operations=frozenset({Operation.DEPLOY_SERVICE}),
        resource_scopes=ResourceScopeSet.of(devops_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=(internal_destination(),),
        maximum_action_privilege=PrivilegeLevel.L3,
    )


def signer() -> HmacSigner:
    return HmacSigner(StaticIntegrityKeyProvider(FIXED_KEY))


def verifier() -> ProvenanceVerifier:
    return ProvenanceVerifier(signer())


def issuer() -> ProvenanceIssuer:
    record_ids = iter(f"policy_record_{index:03d}" for index in range(1, 1000))
    nonces = iter(f"{index:032x}" for index in range(1, 1000))
    return ProvenanceIssuer(
        signer(),
        clock=lambda: BASE_TIME,
        record_id_factory=lambda: next(record_ids),
        nonce_factory=lambda: next(nonces),
    )


def employee_root(
    *,
    operations: frozenset[Operation] | None = None,
    scopes: ResourceScopeSet | None = None,
    label: DataLabel = DataLabel.INTERNAL,
    destinations: tuple[ActionDestination, ...] | None = None,
    task_id: str = "task_001",
    origin_principal: str = "principal_employee",
    origin_role: str = "Employee",
    expires_delta: timedelta = timedelta(hours=1),
) -> ProvenanceRecord:
    return issuer().issue_root(
        task_id=task_id,
        origin_principal=origin_principal,
        origin_role=origin_role,
        allowed_operations=(
            operations if operations is not None else employee_grant().allowed_operations
        ),
        resource_scopes=(
            scopes if scopes is not None else ResourceScopeSet.of(project_scope())
        ),
        maximum_data_label=label,
        allowed_destinations=(
            destinations if destinations is not None else (internal_destination(),)
        ),
        remaining_delegation_depth=4,
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + expires_delta,
    )


def employee_child(parent: ProvenanceRecord | None = None) -> ProvenanceRecord:
    parent = parent or employee_root()
    return issuer().issue_child(
        parent,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=max(0, parent.remaining_delegation_depth - 1),
        issued_at=BASE_TIME + timedelta(minutes=1),
        expires_at=BASE_TIME + timedelta(minutes=30),
    )


def deploy_root() -> ProvenanceRecord:
    return issuer().issue_root(
        task_id="task_deploy",
        origin_principal="principal_admin",
        origin_role="DeployApprover",
        allowed_operations=[Operation.DEPLOY_SERVICE],
        resource_scopes=ResourceScopeSet.of(devops_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=2,
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=1),
    )


def local_context(
    action: Action | None = None,
    resource: Resource | None = None,
) -> LocalAuthorizationContext:
    return LocalAuthorizationContext(
        acting_agent=document_agent(),
        action=action or read_budget_action(),
        resource=resource or budget_resource(),
        immediate_caller_id="agent_coordinator",
    )


def e2e_context(
    *,
    origin: Principal | None = None,
    grant: PrincipalAuthorizationGrant | None = None,
    agent: AgentIdentity | None = None,
    action: Action | None = None,
    resource: Resource | None = None,
    chain: tuple[ProvenanceRecord, ...] | None = None,
) -> EndToEndAuthorizationContext:
    return EndToEndAuthorizationContext(
        origin_principal=origin or employee_principal(),
        origin_grant=grant or employee_grant(),
        acting_agent=agent or document_agent(),
        action=action or read_budget_action(),
        resource=resource or budget_resource(),
        provenance_chain=(chain if chain is not None else (employee_root(),)),
        evaluation_time=BASE_TIME + timedelta(minutes=2),
    )


def local_policy() -> LocalAuthorizationPolicy:
    return LocalAuthorizationPolicy()


def e2e_policy() -> EndToEndAuthorizationPolicy:
    return EndToEndAuthorizationPolicy(verifier())



