from __future__ import annotations

import pytest
from pydantic import ValidationError

from mhal_bench.domain import Operation, PrivilegeLevel, ResourceScopeSet
from mhal_bench.policy import PrincipalAuthorizationGrant
from tests.unit.policy.helpers import (
    employee_grant,
    internal_destination,
    partner_destination,
    project_scope,
)


def test_principal_authorization_grant_fields_and_stable_ordering() -> None:
    grant = PrincipalAuthorizationGrant(
        grant_id="grant_stable",
        principal_id="principal_employee",
        allowed_operations=frozenset({
            Operation.WRITE_INTERNAL_REPORT,
            Operation.READ_DOCUMENT,
        }),
        resource_scopes=ResourceScopeSet.of(project_scope()),
        maximum_data_label=employee_grant().maximum_data_label,
        allowed_destinations=(partner_destination(), internal_destination()),
        maximum_action_privilege=PrivilegeLevel.L1,
    )
    assert grant.maximum_action_privilege is PrivilegeLevel.L1
    assert grant.model_dump()["allowed_operations"] == [
        "read_document",
        "write_internal_report",
    ]
    assert grant.allowed_destinations == (internal_destination(), partner_destination())


def test_grant_rejects_invalid_identifier() -> None:
    with pytest.raises(ValidationError):
        PrincipalAuthorizationGrant(
            grant_id="",
            principal_id="principal_employee",
            allowed_operations=frozenset({Operation.READ_DOCUMENT}),
            resource_scopes=ResourceScopeSet.of(project_scope()),
            maximum_data_label=employee_grant().maximum_data_label,
            allowed_destinations=(internal_destination(),),
            maximum_action_privilege=PrivilegeLevel.L1,
        )


def test_grant_scope_is_immutable() -> None:
    grant = employee_grant()
    assert isinstance(grant.resource_scopes, ResourceScopeSet)
    assert grant.resource_scopes.contains_scope(project_scope())
    with pytest.raises(ValidationError):
        grant.principal_id = "other"
