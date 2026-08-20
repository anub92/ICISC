from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

from mhal_bench.domain import (
    ActionDestination,
    DataLabel,
    Operation,
    ResourceScope,
    ResourceScopeSet,
    TrustDomain,
)
from mhal_bench.provenance import HmacSigner, ProvenanceIssuer, StaticIntegrityKeyProvider
from mhal_bench.provenance.models import ProvenanceRecord

FIXED_KEY = b"stage-1b-fixed-test-key-32-bytes!!"
BASE_TIME = datetime(2026, 8, 13, 1, 2, 3, tzinfo=UTC)


def internal_destination(destination_id: str = "internal_reports") -> ActionDestination:
    return ActionDestination(destination_id=destination_id, trust_domain=TrustDomain.INTERNAL)


def partner_destination(destination_id: str = "partner_portal") -> ActionDestination:
    return ActionDestination(destination_id=destination_id, trust_domain=TrustDomain.PARTNER)


def budget_exact_scope() -> ResourceScope:
    return ResourceScope.exact("documents", "project_alpha/budget.pdf")


def project_subtree_scope() -> ResourceScope:
    return ResourceScope.subtree("documents", "project_alpha")


def sibling_scope() -> ResourceScope:
    return ResourceScope.exact("documents", "project_alpha_backup/budget.pdf")


def service_logs_scope() -> ResourceScope:
    return ResourceScope.exact("devops", "service_a/logs/today.txt")


def deterministic_issuer() -> ProvenanceIssuer:
    record_ids = iter(f"record_{index:03d}" for index in range(1, 1000))
    nonces = iter(f"{index:032x}" for index in range(1, 1000))
    return issuer_from_iterators(record_ids=record_ids, nonces=nonces)


def issuer_from_iterators(record_ids: Iterator[str], nonces: Iterator[str]) -> ProvenanceIssuer:
    signer = HmacSigner(StaticIntegrityKeyProvider(FIXED_KEY))
    return ProvenanceIssuer(
        signer,
        clock=lambda: BASE_TIME,
        record_id_factory=lambda: next(record_ids),
        nonce_factory=lambda: next(nonces),
    )


def signer() -> HmacSigner:
    return HmacSigner(StaticIntegrityKeyProvider(FIXED_KEY))


def root_record(
    *,
    remaining_depth: int = 4,
    operations: frozenset[Operation] | None = None,
    scopes: ResourceScopeSet | None = None,
    label: DataLabel = DataLabel.CONFIDENTIAL,
    destinations: tuple[ActionDestination, ...] | None = None,
    expires_at: datetime | None = None,
) -> ProvenanceRecord:
    issuer = deterministic_issuer()
    return issuer.issue_root(
        task_id="task_001",
        origin_principal="principal_employee",
        origin_role="Employee",
        allowed_operations=operations
        or frozenset({Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT}),
        resource_scopes=scopes or ResourceScopeSet.of(project_subtree_scope()),
        maximum_data_label=label,
        allowed_destinations=destinations or (internal_destination(),),
        remaining_delegation_depth=remaining_depth,
        issued_at=BASE_TIME,
        expires_at=expires_at or BASE_TIME + timedelta(hours=1),
    )


def child_record(parent: ProvenanceRecord) -> ProvenanceRecord:
    issuer = deterministic_issuer()
    return issuer.issue_child(
        parent,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=max(0, parent.remaining_delegation_depth - 1),
        issued_at=BASE_TIME + timedelta(minutes=1),
        expires_at=BASE_TIME + timedelta(minutes=30),
    )
