"""Effective authorization intersection helpers."""

from __future__ import annotations

from mhal_bench.domain import Operation, Principal, Resource, ResourceScopeSet
from mhal_bench.domain.enums import DataLabel, PrivilegeLevel
from mhal_bench.policy.constraints import destinations_intersection, intersect_scope_sets
from mhal_bench.policy.models import EffectiveAuthorization, PrincipalAuthorizationGrant
from mhal_bench.provenance import ProvenanceRecord


def compute_effective_authorization(
    *,
    origin_principal: Principal,
    origin_grant: PrincipalAuthorizationGrant,
    acting_agent_privilege: PrivilegeLevel,
    acting_agent_capabilities: frozenset[Operation],
    resource: Resource,
    leaf_record: ProvenanceRecord,
) -> EffectiveAuthorization:
    """Compute origin/grant/provenance/agent/resource authorization intersection."""
    grant_leaf_scopes = intersect_scope_sets(
        origin_grant.resource_scopes,
        leaf_record.resource_scopes,
    )
    effective_scopes = intersect_scope_sets(grant_leaf_scopes, ResourceScopeSet.of(resource.scope))
    max_label = min(
        origin_grant.maximum_data_label,
        leaf_record.maximum_data_label,
        key=lambda label: label.rank,
    )
    max_privilege = min(
        origin_principal.privilege_level,
        origin_grant.maximum_action_privilege,
        acting_agent_privilege,
        key=lambda level: level.rank,
    )
    return EffectiveAuthorization(
        verified=True,
        allowed_operations=frozenset(
            origin_grant.allowed_operations
            & leaf_record.allowed_operations
            & acting_agent_capabilities
            & resource.allowed_operations
        ),
        resource_scopes=effective_scopes,
        maximum_data_label=max_label,
        allowed_destinations=destinations_intersection(
            origin_grant.allowed_destinations,
            leaf_record.allowed_destinations,
        ),
        maximum_action_privilege=max_privilege,
        origin_principal_id=origin_principal.principal_id,
        task_id=leaf_record.task_id,
        provenance_record_id=leaf_record.record_id,
    )


def empty_effective_authorization(*, verified: bool = False) -> EffectiveAuthorization:
    """Return an empty effective authorization for invalid provenance or denied contexts."""
    return EffectiveAuthorization.empty(verified=verified)


def data_label_minimum(left: DataLabel, right: DataLabel) -> DataLabel:
    """Return the lower of two data labels by explicit rank."""
    return min(left, right, key=lambda label: label.rank)
