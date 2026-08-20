from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from mhal_bench.domain import DataLabel, Operation, ResourceScopeSet
from mhal_bench.provenance import InMemoryReplayRegistry, ProvenanceErrorCode, ProvenanceVerifier
from tests.unit.provenance.helpers import (
    BASE_TIME,
    budget_exact_scope,
    deterministic_issuer,
    internal_destination,
    root_record,
    signer,
)


def verifier() -> ProvenanceVerifier:
    return ProvenanceVerifier(signer())


def test_verify_repeated_is_allowed_but_consume_is_once() -> None:
    root = root_record()
    registry = InMemoryReplayRegistry()
    assert verifier().verify(root, now=BASE_TIME).ok
    assert verifier().verify(root, now=BASE_TIME).ok
    assert verifier().verify_and_consume(root, registry, now=BASE_TIME).ok
    second = verifier().verify_and_consume(root, registry, now=BASE_TIME)
    assert not second.ok
    assert second.errors == (ProvenanceErrorCode.REPLAY_DETECTED,)


def test_invalid_and_expired_records_are_not_consumed() -> None:
    registry = InMemoryReplayRegistry()
    root = root_record()
    tampered = root.model_copy(update={"task_id": "task_other"})
    assert not verifier().verify_and_consume(tampered, registry, now=BASE_TIME).ok
    assert len(registry) == 0
    expired = root_record(expires_at=BASE_TIME + timedelta(seconds=1))
    assert (
        not verifier()
        .verify_and_consume(expired, registry, now=BASE_TIME + timedelta(seconds=2))
        .ok
    )
    assert len(registry) == 0


def test_sibling_children_consume_independently_and_registry_instances_are_isolated() -> None:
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
        previous_hop="agent_analysis",
        allowed_operations=[Operation.WRITE_INTERNAL_REPORT],
        resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
        maximum_data_label=DataLabel.INTERNAL,
        allowed_destinations=[internal_destination()],
        remaining_delegation_depth=2,
        issued_at=BASE_TIME + timedelta(minutes=2),
    )
    first_registry = InMemoryReplayRegistry()
    second_registry = InMemoryReplayRegistry()
    assert verifier().verify_and_consume(first, first_registry, parent=root, now=BASE_TIME).ok
    assert verifier().verify_and_consume(second, first_registry, parent=root, now=BASE_TIME).ok
    assert len(first_registry) == 2
    assert verifier().verify_and_consume(first, second_registry, parent=root, now=BASE_TIME).ok
    assert len(second_registry) == 1


def test_concurrent_consume_allows_exactly_one_success() -> None:
    root = root_record()
    registry = InMemoryReplayRegistry()
    local_verifier = verifier()

    def consume() -> bool:
        return local_verifier.verify_and_consume(root, registry, now=BASE_TIME).ok

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(lambda _: consume(), range(20)))
    assert results.count(True) == 1
    assert results.count(False) == 19
