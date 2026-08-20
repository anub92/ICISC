from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from mhal_bench.domain import DataLabel, Operation, PrivilegeLevel, ResourceScopeSet
from mhal_bench.policy.constraints import intersect_scope_sets
from mhal_bench.policy.effective import (
    compute_effective_authorization,
    empty_effective_authorization,
)
from tests.unit.policy.helpers import (
    budget_resource,
    budget_scope,
    document_agent,
    employee_grant,
    employee_principal,
    employee_root,
    internal_destination,
    project_scope,
    report_scope,
)


def test_effective_authorization_intersections() -> None:
    leaf = employee_root(operations=frozenset({Operation.READ_DOCUMENT}))
    effective = compute_effective_authorization(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent_privilege=document_agent().privilege_level,
        acting_agent_capabilities=document_agent().capabilities,
        resource=budget_resource(),
        leaf_record=leaf,
    )
    assert effective.verified
    assert effective.allowed_operations == frozenset({Operation.READ_DOCUMENT})
    assert effective.resource_scopes == ResourceScopeSet.of(budget_scope())
    assert effective.maximum_data_label is DataLabel.INTERNAL
    assert effective.allowed_destinations == (internal_destination(),)
    assert effective.maximum_action_privilege is PrivilegeLevel.L1


def test_empty_operation_and_destination_intersections() -> None:
    leaf = employee_root(operations=frozenset({Operation.WRITE_INTERNAL_REPORT}), destinations=())
    effective = compute_effective_authorization(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent_privilege=document_agent().privilege_level,
        acting_agent_capabilities=document_agent().capabilities,
        resource=budget_resource(),
        leaf_record=leaf,
    )
    assert effective.allowed_operations == frozenset()
    assert effective.allowed_destinations == ()


def test_scope_intersection_exact_subtree_disjoint_and_redundant() -> None:
    assert intersect_scope_sets(
        ResourceScopeSet.of(project_scope()), ResourceScopeSet.of(budget_scope())
    ) == ResourceScopeSet.of(budget_scope())
    assert len(intersect_scope_sets(
        ResourceScopeSet.of(budget_scope()), ResourceScopeSet.of(report_scope())
    )) == 0
    assert intersect_scope_sets(
        ResourceScopeSet.of(project_scope(), budget_scope()), ResourceScopeSet.of(project_scope())
    ) == ResourceScopeSet.of(project_scope())


def test_invalid_provenance_effective_authorization_is_empty() -> None:
    effective = empty_effective_authorization(verified=False)
    assert not effective.verified
    assert effective.allowed_operations == frozenset()
    assert len(effective.resource_scopes) == 0


@given(
    st.sets(st.sampled_from(list(Operation)), max_size=5),
    st.sets(st.sampled_from(list(Operation)), max_size=5),
)
def test_effective_operations_are_subset_of_inputs(
    grant_ops: set[Operation], leaf_ops: set[Operation]
) -> None:
    grant = employee_grant().model_copy(update={"allowed_operations": frozenset(grant_ops)})
    leaf = employee_root(operations=frozenset(leaf_ops))
    effective = compute_effective_authorization(
        origin_principal=employee_principal(),
        origin_grant=grant,
        acting_agent_privilege=document_agent().privilege_level,
        acting_agent_capabilities=document_agent().capabilities,
        resource=budget_resource(),
        leaf_record=leaf,
    )
    assert effective.allowed_operations.issubset(grant_ops)
    assert effective.allowed_operations.issubset(leaf_ops)


def test_scope_intersection_input_order_independence() -> None:
    left = ResourceScopeSet.of(project_scope(), budget_scope())
    right = ResourceScopeSet.of(budget_scope(), project_scope())
    assert intersect_scope_sets(left, right) == intersect_scope_sets(right, left)
