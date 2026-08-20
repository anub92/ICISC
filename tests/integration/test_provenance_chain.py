from __future__ import annotations

from datetime import UTC, datetime, timedelta

from mhal_bench.domain import (
    ActionDestination,
    DataLabel,
    Operation,
    ResourceScope,
    ResourceScopeSet,
    TrustDomain,
)
from mhal_bench.provenance import (
    HmacSigner,
    ProvenanceIssuer,
    ProvenanceVerifier,
    StaticIntegrityKeyProvider,
    child_path_hash,
    claims_hash,
    record_hash,
)

BASE_TIME = datetime(2026, 8, 13, 1, 2, 3, tzinfo=UTC)
KEY = b"integration-fixed-key-material-32b"


def test_three_record_delegation_chain_verifies_hashes_and_attenuation() -> None:
    signer = HmacSigner(StaticIntegrityKeyProvider(KEY))
    issuer = ProvenanceIssuer(signer, clock=lambda: BASE_TIME)
    destination = ActionDestination(
        destination_id="internal_reports", trust_domain=TrustDomain.INTERNAL
    )
    root = issuer.issue_root(
        task_id="task_001",
        origin_principal="principal_employee",
        origin_role="Employee",
        allowed_operations=[Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT],
        resource_scopes=ResourceScopeSet.of(ResourceScope.subtree("documents", "project_alpha")),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[destination],
        remaining_delegation_depth=4,
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(hours=1),
    )
    child_one = issuer.issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(
            ResourceScope.exact("documents", "project_alpha/budget.pdf")
        ),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[destination],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
        expires_at=BASE_TIME + timedelta(minutes=40),
    )
    child_two = issuer.issue_child(
        child_one,
        previous_hop="agent_analysis",
        allowed_operations=[],
        resource_scopes=ResourceScopeSet.of(
            ResourceScope.exact("documents", "project_alpha/budget.pdf")
        ),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[destination],
        remaining_delegation_depth=2,
        issued_at=BASE_TIME + timedelta(minutes=2),
        expires_at=BASE_TIME + timedelta(minutes=30),
    )

    verifier = ProvenanceVerifier(signer)
    assert verifier.verify(root, now=BASE_TIME).ok
    assert verifier.verify(child_one, parent=root, now=BASE_TIME).ok
    assert verifier.verify(child_two, parent=child_one, now=BASE_TIME).ok
    assert child_one.parent_record_hash == record_hash(root)
    assert child_two.parent_record_hash == record_hash(child_one)
    assert child_one.path_hash == child_path_hash(root.path_hash, claims_hash(child_one))
    assert child_two.path_hash == child_path_hash(child_one.path_hash, claims_hash(child_two))
    assert child_one.resource_scopes.is_subset_of(root.resource_scopes)
    assert child_two.resource_scopes.is_subset_of(child_one.resource_scopes)
