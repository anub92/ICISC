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
    ProvenanceErrorCode,
    ProvenanceIssuer,
    ProvenanceRecord,
    ProvenanceVerifier,
    StaticIntegrityKeyProvider,
    record_hash,
)

BASE_TIME = datetime(2026, 8, 13, 1, 2, 3, tzinfo=UTC)
KEY = b"integration-fixed-key-material-32b"


def _root_and_child() -> tuple[ProvenanceVerifier, ProvenanceRecord, ProvenanceRecord]:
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
    child = issuer.issue_child(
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
        expires_at=BASE_TIME + timedelta(minutes=30),
    )
    return ProvenanceVerifier(signer), root, child


def test_tampered_child_and_parent_are_detected() -> None:
    verifier, root, child = _root_and_child()
    tampered_child = child.model_copy(
        update={"allowed_operations": frozenset({Operation.DEPLOY_SERVICE})}
    )
    child_result = verifier.verify(tampered_child, parent=root, now=BASE_TIME)
    assert not child_result.ok
    assert ProvenanceErrorCode.INVALID_SIGNATURE in child_result.errors
    assert ProvenanceErrorCode.OPERATION_WIDENING in child_result.errors

    tampered_parent = root.model_copy(update={"path_hash": "f" * 64})
    parent_result = verifier.verify(child, parent=tampered_parent, now=BASE_TIME)
    assert not parent_result.ok
    assert ProvenanceErrorCode.PARENT_RECORD_HASH_MISMATCH in parent_result.errors
    assert ProvenanceErrorCode.PATH_HASH_MISMATCH in parent_result.errors


def test_parent_signature_tampering_breaks_child_verification() -> None:
    verifier, root, child = _root_and_child()
    assert child.parent_record_hash == record_hash(root)
    tampered_parent = root.model_copy(update={"integrity_tag": "f" * 64})
    result = verifier.verify(child, parent=tampered_parent, now=BASE_TIME)
    assert not result.ok
    assert ProvenanceErrorCode.INVALID_SIGNATURE in result.errors
    assert ProvenanceErrorCode.PARENT_RECORD_HASH_MISMATCH in result.errors
