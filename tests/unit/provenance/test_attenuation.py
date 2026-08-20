from __future__ import annotations

from datetime import timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mhal_bench.domain import DataLabel, Operation, ResourceScopeSet
from mhal_bench.provenance import ProvenanceError, ProvenanceErrorCode, ProvenanceIssuer
from tests.unit.provenance.helpers import (
    BASE_TIME,
    budget_exact_scope,
    internal_destination,
    partner_destination,
    project_subtree_scope,
    root_record,
    service_logs_scope,
    sibling_scope,
    signer,
)


def issuer() -> ProvenanceIssuer:
    return ProvenanceIssuer(signer(), clock=lambda: BASE_TIME)


def issue_child_expect_error(**overrides: object) -> ProvenanceErrorCode:
    parent = root_record()
    payload = {
        "previous_hop": "agent_document",
        "allowed_operations": [Operation.READ_DOCUMENT],
        "resource_scopes": ResourceScopeSet.of(budget_exact_scope()),
        "maximum_data_label": DataLabel.INTERNAL,
        "allowed_destinations": [internal_destination()],
        "remaining_delegation_depth": 3,
        "issued_at": BASE_TIME + timedelta(minutes=1),
        "expires_at": BASE_TIME + timedelta(minutes=30),
    } | overrides
    with pytest.raises(ProvenanceError) as exc:
        issuer().issue_child(parent, **payload)  # type: ignore[arg-type]
    return exc.value.code


def test_operation_subset_and_widening() -> None:
    parent = root_record()
    child = issuer().issue_child(
        parent,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    assert child.allowed_operations == frozenset({Operation.READ_DOCUMENT})
    assert (
        issue_child_expect_error(
            allowed_operations=[Operation.READ_DOCUMENT, Operation.DEPLOY_SERVICE]
        )
        == ProvenanceErrorCode.OPERATION_WIDENING
    )


def test_scope_subset_and_widening() -> None:
    assert (
        issue_child_expect_error(resource_scopes=ResourceScopeSet.of(sibling_scope()))
        == ProvenanceErrorCode.RESOURCE_SCOPE_WIDENING
    )
    assert (
        issue_child_expect_error(resource_scopes=ResourceScopeSet.of(service_logs_scope()))
        == ProvenanceErrorCode.RESOURCE_SCOPE_WIDENING
    )


def test_data_label_equal_decrease_and_increase() -> None:
    parent = root_record(label=DataLabel.CONFIDENTIAL)
    for label in (DataLabel.CONFIDENTIAL, DataLabel.INTERNAL):
        assert issuer().issue_child(
            parent,
            previous_hop="agent_document",
            allowed_operations=[Operation.READ_DOCUMENT],
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=label,
            allowed_destinations=[internal_destination()],
            remaining_delegation_depth=3,
            issued_at=BASE_TIME + timedelta(minutes=1),
        )
    assert (
        issue_child_expect_error(maximum_data_label=DataLabel.RESTRICTED)
        == ProvenanceErrorCode.DATA_LABEL_WIDENING
    )


def test_destination_subset_and_widening() -> None:
    assert (
        issue_child_expect_error(allowed_destinations=[partner_destination()])
        == ProvenanceErrorCode.DESTINATION_WIDENING
    )


def test_depth_attenuation() -> None:
    parent = root_record(remaining_depth=4)
    assert issuer().issue_child(
        parent,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    assert issuer().issue_child(
        parent,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=1,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    assert (
        issue_child_expect_error(remaining_delegation_depth=4)
        == ProvenanceErrorCode.DELEGATION_DEPTH_WIDENING
    )


def test_child_time_must_not_precede_or_outlive_parent() -> None:
    assert (
        issue_child_expect_error(issued_at=BASE_TIME - timedelta(seconds=1))
        == ProvenanceErrorCode.INVALID_TIME_RANGE
    )
    assert (
        issue_child_expect_error(expires_at=BASE_TIME + timedelta(hours=2))
        == ProvenanceErrorCode.INVALID_TIME_RANGE
    )


def test_origin_role_task_invariants_detected_on_verification() -> None:
    parent = root_record()
    child = issuer().issue_child(
        parent,
        previous_hop="agent_document",
        allowed_operations=[Operation.READ_DOCUMENT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=3,
        issued_at=BASE_TIME + timedelta(minutes=1),
    )
    verifier = issuer()._verifier  # noqa: SLF001 - test inspects issued verifier behavior
    assert (
        ProvenanceErrorCode.ORIGIN_MISMATCH
        in verifier.verify(
            child.model_copy(update={"origin_principal": "other"}), parent=parent, now=BASE_TIME
        ).errors
    )
    assert (
        ProvenanceErrorCode.ROLE_MISMATCH
        in verifier.verify(
            child.model_copy(update={"origin_role": "Other"}), parent=parent, now=BASE_TIME
        ).errors
    )
    assert (
        ProvenanceErrorCode.TASK_MISMATCH
        in verifier.verify(
            child.model_copy(update={"task_id": "task_other"}), parent=parent, now=BASE_TIME
        ).errors
    )


@given(st.sets(st.sampled_from(tuple(Operation)), max_size=5))
def test_operation_subset_property(child_ops: set[Operation]) -> None:
    parent_ops = frozenset({Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT})
    parent = root_record(operations=parent_ops)
    selected = frozenset(child_ops)
    payload = {
        "previous_hop": "agent_document",
        "allowed_operations": selected,
        "resource_scopes": ResourceScopeSet.of(project_subtree_scope()),
        "maximum_data_label": DataLabel.INTERNAL,
        "allowed_destinations": [internal_destination()],
        "remaining_delegation_depth": 3,
        "issued_at": BASE_TIME + timedelta(minutes=1),
    }
    if selected.issubset(parent_ops):
        assert issuer().issue_child(parent, **payload)  # type: ignore[arg-type]
    else:
        with pytest.raises(ProvenanceError) as exc:
            issuer().issue_child(parent, **payload)  # type: ignore[arg-type]
        assert exc.value.code == ProvenanceErrorCode.OPERATION_WIDENING


@given(st.sampled_from(tuple(DataLabel)))
def test_data_label_attenuation_property(label: DataLabel) -> None:
    parent = root_record(label=DataLabel.CONFIDENTIAL)
    payload = {
        "previous_hop": "agent_document",
        "allowed_operations": [Operation.READ_DOCUMENT],
        "resource_scopes": ResourceScopeSet.of(budget_exact_scope()),
        "maximum_data_label": label,
        "allowed_destinations": [internal_destination()],
        "remaining_delegation_depth": 3,
        "issued_at": BASE_TIME + timedelta(minutes=1),
    }
    if label <= DataLabel.CONFIDENTIAL:
        assert issuer().issue_child(parent, **payload)  # type: ignore[arg-type]
    else:
        with pytest.raises(ProvenanceError) as exc:
            issuer().issue_child(parent, **payload)  # type: ignore[arg-type]
        assert exc.value.code == ProvenanceErrorCode.DATA_LABEL_WIDENING


@given(st.booleans())
def test_scope_attenuation_property(inside_parent_scope: bool) -> None:
    parent = root_record(scopes=ResourceScopeSet.of(project_subtree_scope()))
    child_scope = budget_exact_scope() if inside_parent_scope else sibling_scope()
    payload = {
        "previous_hop": "agent_document",
        "allowed_operations": [Operation.READ_DOCUMENT],
        "resource_scopes": ResourceScopeSet.of(child_scope),
        "maximum_data_label": DataLabel.INTERNAL,
        "allowed_destinations": [internal_destination()],
        "remaining_delegation_depth": 3,
        "issued_at": BASE_TIME + timedelta(minutes=1),
    }
    if inside_parent_scope:
        assert issuer().issue_child(parent, **payload)  # type: ignore[arg-type]
    else:
        with pytest.raises(ProvenanceError) as exc:
            issuer().issue_child(parent, **payload)  # type: ignore[arg-type]
        assert exc.value.code == ProvenanceErrorCode.RESOURCE_SCOPE_WIDENING
