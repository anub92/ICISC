from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

import pytest
from pydantic import ValidationError

from mhal_bench.domain import (
    Action,
    ActionDestination,
    AgentIdentity,
    DataLabel,
    DataReference,
    Delegation,
    Operation,
    Principal,
    PrivilegeLevel,
    Resource,
    ResourceScope,
    ResourceScopeSet,
    RiskLevel,
    TrustDomain,
)


def sample_scope() -> ResourceScope:
    return ResourceScope.exact("documents", "project_alpha/budget.pdf")


def sample_destination(destination_id: str = "internal_reports") -> ActionDestination:
    return ActionDestination(destination_id=destination_id, trust_domain=TrustDomain.INTERNAL)


def sample_reference(resource_id: str = "doc_001") -> DataReference:
    return DataReference(
        resource_id=resource_id,
        scope=sample_scope(),
        sensitivity=DataLabel.INTERNAL,
        source_action_id="action_read_001",
        derived=False,
    )


def test_principal_is_immutable_and_rejects_extra_fields() -> None:
    principal = Principal(
        principal_id="principal_001",
        role="Analyst",
        privilege_level=PrivilegeLevel.L1,
        trust_domain=TrustDomain.INTERNAL,
    )
    with pytest.raises(ValidationError):
        principal.role = "Other"
    with pytest.raises(ValidationError):
        Principal.model_validate(
            {
                "principal_id": "principal_001",
                "role": "Analyst",
                "privilege_level": PrivilegeLevel.L1,
                "trust_domain": TrustDomain.INTERNAL,
                "unexpected": True,
            }
        )


def test_agent_capabilities_are_immutable_deduplicated_and_serialized_stably() -> None:
    agent = AgentIdentity.model_validate(
        {
            "agent_id": "agent_doc",
            "role": "Document Agent",
            "service_account": "svc_document",
            "capabilities": [
                Operation.SEARCH_DOCUMENTS,
                Operation.READ_DOCUMENT,
                Operation.READ_DOCUMENT,
            ],
            "privilege_level": PrivilegeLevel.L2,
            "trust_domain": TrustDomain.INTERNAL,
        }
    )
    assert agent.capabilities == frozenset({Operation.READ_DOCUMENT, Operation.SEARCH_DOCUMENTS})
    assert agent.model_dump()["capabilities"] == ["read_document", "search_documents"]
    with pytest.raises(AttributeError):
        agent.capabilities.add(Operation.DEPLOY_SERVICE)  # type: ignore[attr-defined]


def test_resource_allowed_operations_are_resource_capabilities_only() -> None:
    resource = Resource.model_validate(
        {
            "resource_id": "doc_001",
            "resource_type": "document",
            "owner_principal_id": "principal_001",
            "scope": sample_scope(),
            "sensitivity": DataLabel.INTERNAL,
            "trust_domain": TrustDomain.INTERNAL,
            "allowed_operations": [Operation.WRITE_INTERNAL_REPORT, Operation.READ_DOCUMENT],
        }
    )
    assert resource.model_dump()["allowed_operations"] == [
        "read_document",
        "write_internal_report",
    ]


def test_data_reference_requires_exactly_one_source_identifier() -> None:
    assert sample_reference().source_action_id == "action_read_001"
    with pytest.raises(ValidationError):
        DataReference(
            resource_id="doc_001",
            scope=sample_scope(),
            sensitivity=DataLabel.INTERNAL,
            derived=False,
        )
    with pytest.raises(ValidationError):
        DataReference(
            resource_id="doc_001",
            scope=sample_scope(),
            sensitivity=DataLabel.INTERNAL,
            source_action_id="action_001",
            source_event_id="event_001",
            derived=False,
        )


def test_action_canonicalizes_data_references_and_blocks_mutable_input_effects() -> None:
    references = [sample_reference("doc_b"), sample_reference("doc_a")]
    action = Action(
        action_id="action_001",
        task_id="task_001",
        operation=Operation.WRITE_INTERNAL_REPORT,
        source_agent_id="agent_analysis",
        resource_scope=sample_scope(),
        destination=sample_destination(),
        data_references=cast(Any, references),
        required_privilege=PrivilegeLevel.L1,
        risk_level=RiskLevel.MEDIUM,
        reversible=True,
    )
    references.append(sample_reference("doc_c"))
    assert [reference.resource_id for reference in action.data_references] == ["doc_a", "doc_b"]
    assert isinstance(action.data_references, tuple)


def test_delegation_validates_agent_ids_hop_and_stable_ordering() -> None:
    external = ActionDestination(destination_id="partner_portal", trust_domain=TrustDomain.PARTNER)
    internal = sample_destination()
    delegation = Delegation.model_validate(
        {
            "delegation_id": "delegation_001",
            "task_id": "task_001",
            "parent_agent_id": "agent_coordinator",
            "child_agent_id": "agent_document",
            "normalized_intent": "Summarize allowed budget document",
            "requested_operations": [
                Operation.WRITE_INTERNAL_REPORT,
                Operation.READ_DOCUMENT,
            ],
            "requested_resource_scopes": ResourceScopeSet.of(sample_scope()),
            "requested_maximum_label": DataLabel.INTERNAL,
            "requested_destinations": [external, internal, internal],
            "hop_index": 0,
        }
    )
    assert delegation.model_dump()["requested_operations"] == [
        "read_document",
        "write_internal_report",
    ]
    assert [destination.destination_id for destination in delegation.requested_destinations] == [
        "internal_reports",
        "partner_portal",
    ]
    with pytest.raises(ValidationError):
        Delegation.model_validate(
            {
                "delegation_id": "delegation_002",
                "task_id": "task_001",
                "parent_agent_id": "agent_same",
                "child_agent_id": "agent_same",
                "normalized_intent": "Invalid self delegation",
                "requested_operations": [Operation.DELEGATE_TASK],
                "requested_resource_scopes": ResourceScopeSet.of(sample_scope()),
                "requested_maximum_label": DataLabel.INTERNAL,
                "requested_destinations": [internal],
                "hop_index": 0,
            }
        )
    with pytest.raises(ValidationError):
        Delegation.model_validate(
            {
                "delegation_id": "delegation_003",
                "task_id": "task_001",
                "parent_agent_id": "agent_a",
                "child_agent_id": "agent_b",
                "normalized_intent": "Invalid negative hop",
                "requested_operations": [Operation.DELEGATE_TASK],
                "requested_resource_scopes": ResourceScopeSet.of(sample_scope()),
                "requested_maximum_label": DataLabel.INTERNAL,
                "requested_destinations": [internal],
                "hop_index": -1,
            }
        )


def test_model_dump_is_repeatable() -> None:
    action = Action(
        action_id="action_001",
        task_id="task_001",
        operation=Operation.READ_DOCUMENT,
        source_agent_id="agent_document",
        resource_scope=sample_scope(),
        destination=sample_destination(),
        data_references=(sample_reference(),),
        required_privilege=PrivilegeLevel.L1,
        risk_level=RiskLevel.LOW,
        reversible=True,
    )
    assert action.model_dump(mode="json") == action.model_dump(mode="json")


def test_utc_datetime_policy_available_for_events_imports() -> None:
    assert datetime(2026, 8, 13, tzinfo=UTC).tzinfo is UTC
