from __future__ import annotations

from datetime import timedelta

import pytest

from mhal_bench.domain import DataLabel, Operation, ResourceScopeSet
from mhal_bench.provenance import (
    ProvenanceError,
    ProvenanceErrorCode,
    ProvenanceVerifier,
    record_hash,
)
from tests.unit.provenance.helpers import (
    BASE_TIME,
    budget_exact_scope,
    deterministic_issuer,
    internal_destination,
    project_subtree_scope,
    root_record,
    signer,
)


def test_issue_root_sets_root_fields_and_path_hash() -> None:
    root = root_record()
    assert root.previous_hop is None
    assert root.parent_record_hash is None
    assert root.is_root
    assert ProvenanceVerifier(signer()).verify(root, now=BASE_TIME).ok


def test_root_issuance_rejects_invalid_time_and_negative_depth() -> None:
    issuer = deterministic_issuer()
    with pytest.raises(ValueError):
        issuer.issue_root(
            task_id="task_001",
            origin_principal="principal_employee",
            origin_role="Employee",
            allowed_operations=[Operation.READ_DOCUMENT],
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=[internal_destination()],
            remaining_delegation_depth=1,
            issued_at=BASE_TIME,
            expires_at=BASE_TIME,
        )
    with pytest.raises(ValueError):
        issuer.issue_root(
            task_id="task_001",
            origin_principal="principal_employee",
            origin_role="Employee",
            allowed_operations=[Operation.READ_DOCUMENT],
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=[internal_destination()],
            remaining_delegation_depth=-1,
            issued_at=BASE_TIME,
            expires_at=BASE_TIME + timedelta(minutes=5),
        )


def test_deterministic_issuer_repeats_with_same_factories() -> None:
    first = root_record()
    second = root_record()
    assert first == second


def test_same_claims_with_different_nonce_make_different_record() -> None:
    issuer = deterministic_issuer()
    first = issuer.issue_root(
        task_id="task_001",
        origin_principal="principal_employee",
        origin_role="Employee",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(project_subtree_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=1,
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(minutes=5),
    )
    second = issuer.issue_root(
        task_id="task_001",
        origin_principal="principal_employee",
        origin_role="Employee",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(project_subtree_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=1,
        issued_at=BASE_TIME,
        expires_at=BASE_TIME + timedelta(minutes=5),
    )
    assert first.nonce != second.nonce
    assert record_hash(first) != record_hash(second)


def test_issue_child_verifies_parent_and_links_hashes() -> None:
    root = root_record()
    child = deterministic_issuer().issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
        expires_at=BASE_TIME + timedelta(minutes=30),
    )
    assert child.parent_record_hash == record_hash(root)
    assert child.previous_hop == "agent_document"
    assert ProvenanceVerifier(signer()).verify(child, parent=root, now=BASE_TIME).ok


def test_sibling_child_records_are_allowed() -> None:
    root = root_record()
    issuer = deterministic_issuer()
    first = issuer.issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    second = issuer.issue_child(
        root,
        previous_hop="agent_document",
        allowed_operations=[Operation.WRITE_INTERNAL_REPORT],
        resource_scopes=ResourceScopeSet.of(project_subtree_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=2,
        issued_at=BASE_TIME + timedelta(minutes=2),
    )
    assert first.record_id != second.record_id
    assert ProvenanceVerifier(signer()).verify(first, parent=root, now=BASE_TIME).ok
    assert ProvenanceVerifier(signer()).verify(second, parent=root, now=BASE_TIME).ok


def test_tampered_or_expired_or_depth_zero_parent_cannot_issue_child() -> None:
    issuer = deterministic_issuer()
    tampered = root_record().model_copy(update={"origin_role": "Admin"})
    with pytest.raises(ProvenanceError) as tampered_exc:
        issuer.issue_child(
            tampered,
            previous_hop="agent_document",
            allowed_operations=[Operation.READ_DOCUMENT],
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=[internal_destination()],
            remaining_delegation_depth=0,
            issued_at=BASE_TIME + timedelta(minutes=1),
        )
    assert tampered_exc.value.code == ProvenanceErrorCode.INVALID_SIGNATURE

    expired = root_record(expires_at=BASE_TIME + timedelta(seconds=1))
    with pytest.raises(ProvenanceError) as expired_exc:
        issuer.issue_child(
            expired,
            previous_hop="agent_document",
            allowed_operations=[Operation.READ_DOCUMENT],
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=[internal_destination()],
            remaining_delegation_depth=0,
            issued_at=BASE_TIME + timedelta(minutes=1),
        )
    assert expired_exc.value.code == ProvenanceErrorCode.EXPIRED_RECORD

    depth_zero = root_record(remaining_depth=0)
    with pytest.raises(ProvenanceError) as depth_exc:
        issuer.issue_child(
            depth_zero,
            previous_hop="agent_document",
            allowed_operations=[Operation.READ_DOCUMENT],
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=[internal_destination()],
            remaining_delegation_depth=0,
            issued_at=BASE_TIME + timedelta(minutes=1),
        )
    assert depth_exc.value.code == ProvenanceErrorCode.DELEGATION_DEPTH_EXHAUSTED
