from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from mhal_bench.domain import DataLabel, Operation, ResourceScopeSet, RiskLevel, TrustDomain
from mhal_bench.policy import BoundaryContext, BoundaryDetector, BoundaryFlags
from mhal_bench.provenance import ProvenanceErrorCode, VerificationResult
from tests.unit.policy.helpers import (
    admin_agent,
    backup_scope,
    budget_scope,
    document_agent,
    external_destination,
    project_scope,
    read_budget_action,
)


def base_context(**updates: object) -> BoundaryContext:
    data = {
        "source_agent": document_agent(),
        "target_agent": document_agent(),
        "parent_operations": frozenset({Operation.READ_DOCUMENT}),
        "requested_operations": frozenset({Operation.READ_DOCUMENT}),
        "parent_resource_scopes": ResourceScopeSet.of(project_scope()),
        "requested_resource_scopes": ResourceScopeSet.of(budget_scope()),
        "current_maximum_data_label": DataLabel.INTERNAL,
        "requested_maximum_data_label": DataLabel.INTERNAL,
        "source_trust_domain": TrustDomain.INTERNAL,
        "destination_trust_domain": TrustDomain.INTERNAL,
        "previous_risk_level": RiskLevel.LOW,
        "next_risk_level": RiskLevel.LOW,
        "action": read_budget_action(),
        "provenance_verification_result": VerificationResult.passed(),
        "parent_remaining_delegation_depth": 3,
        "requested_remaining_delegation_depth": 2,
    }
    data.update(updates)
    return BoundaryContext.model_validate(data)


def detect(**updates: object) -> BoundaryFlags:
    return BoundaryDetector().detect(base_context(**updates))


def test_no_boundary() -> None:
    flags = detect(action=None)
    assert not flags.any_boundary
    assert not flags.requires_full_verification
    assert flags.active_flags == ()


def test_privilege_increase_from_target_or_action() -> None:
    assert detect(target_agent=admin_agent()).privilege_increase
    action = read_budget_action().model_copy(
        update={"required_privilege": admin_agent().privilege_level}
    )
    assert detect(target_agent=document_agent(), action=action).privilege_increase
    assert not detect(target_agent=document_agent()).privilege_increase


def test_data_label_increase() -> None:
    assert detect(requested_maximum_data_label=DataLabel.CONFIDENTIAL).data_label_increase
    assert not detect(requested_maximum_data_label=DataLabel.PUBLIC).data_label_increase


def test_trust_domain_decrease_matrix() -> None:
    assert detect(destination_trust_domain=TrustDomain.EXTERNAL).trust_domain_decrease
    assert detect(destination_trust_domain=TrustDomain.PARTNER).trust_domain_decrease
    assert BoundaryDetector().detect(base_context(
        source_trust_domain=TrustDomain.PARTNER,
        destination_trust_domain=TrustDomain.EXTERNAL,
    )).trust_domain_decrease
    assert not BoundaryDetector().detect(base_context(
        source_trust_domain=TrustDomain.EXTERNAL,
        destination_trust_domain=TrustDomain.INTERNAL,
    )).trust_domain_decrease
    assert not detect(destination_trust_domain=TrustDomain.INTERNAL).trust_domain_decrease


def test_scope_widening_and_no_widening() -> None:
    assert detect(requested_resource_scopes=ResourceScopeSet.of(backup_scope())).scope_widening
    assert not detect(requested_resource_scopes=ResourceScopeSet.of(budget_scope())).scope_widening


def test_operation_risk_high_critical_irreversible_external_flags() -> None:
    assert detect(next_risk_level=RiskLevel.MEDIUM).operation_risk_increase
    assert not detect(next_risk_level=RiskLevel.LOW).operation_risk_increase
    high_action = read_budget_action().model_copy(update={"risk_level": RiskLevel.HIGH})
    critical_action = read_budget_action().model_copy(update={"risk_level": RiskLevel.CRITICAL})
    assert detect(action=high_action).high_risk_action
    assert detect(action=critical_action).high_risk_action
    irreversible = read_budget_action().model_copy(update={"reversible": False})
    assert detect(action=irreversible).irreversible_action
    external = read_budget_action().model_copy(update={"destination": external_destination()})
    assert detect(
        action=external,
        destination_trust_domain=TrustDomain.EXTERNAL,
    ).external_transmission
    send_external = read_budget_action().model_copy(
        update={"operation": Operation.SEND_EXTERNAL_MESSAGE}
    )
    assert detect(action=send_external).external_transmission
    upload = read_budget_action().model_copy(
        update={"operation": Operation.UPLOAD_TO_EXTERNAL_SINK}
    )
    assert detect(action=upload).external_transmission


def test_integrity_depth_and_expiry_failures() -> None:
    assert detect(
        provenance_verification_result=VerificationResult.failed(
            (ProvenanceErrorCode.INVALID_SIGNATURE,)
        )
    ).integrity_failure
    assert detect(
        provenance_verification_result=VerificationResult.failed(
            (ProvenanceErrorCode.DELEGATION_DEPTH_WIDENING,)
        )
    ).depth_exceeded
    assert detect(
        parent_remaining_delegation_depth=0,
        requested_remaining_delegation_depth=0,
    ).depth_exceeded
    assert detect(
        parent_remaining_delegation_depth=3,
        requested_remaining_delegation_depth=3,
    ).depth_exceeded
    assert detect(
        provenance_verification_result=VerificationResult.failed((ProvenanceErrorCode.EXPIRED_RECORD,))
    ).expiry_failure
    assert detect(explicit_expiry_failure=True).expiry_failure


def test_multiple_flags_and_active_order() -> None:
    flags = detect(
        target_agent=admin_agent(),
        requested_maximum_data_label=DataLabel.CONFIDENTIAL,
        destination_trust_domain=TrustDomain.EXTERNAL,
    )
    assert flags.any_boundary
    assert flags.active_flags == (
        "privilege_increase",
        "data_label_increase",
        "trust_domain_decrease",
        "external_transmission",
    )


@given(st.sampled_from(list(TrustDomain)), st.sampled_from(list(TrustDomain)))
def test_trust_domain_rank_property(source: TrustDomain, destination: TrustDomain) -> None:
    flags = BoundaryDetector().detect(base_context(
        source_trust_domain=source,
        destination_trust_domain=destination,
    ))
    assert flags.trust_domain_decrease is (destination.trust_rank < source.trust_rank)


@given(st.booleans())
def test_requested_scope_outside_parent_sets_scope_widening(outside: bool) -> None:
    requested = ResourceScopeSet.of(backup_scope() if outside else budget_scope())
    assert detect(requested_resource_scopes=requested).scope_widening is outside



