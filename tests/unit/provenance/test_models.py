from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from mhal_bench.domain import DataLabel, Operation, ResourceScopeSet
from mhal_bench.provenance.models import ProvenanceClaims, ProvenanceRecord
from tests.unit.provenance.helpers import (
    BASE_TIME,
    budget_exact_scope,
    internal_destination,
    root_record,
)


def test_record_model_is_immutable_and_extra_forbidden() -> None:
    record = root_record()
    with pytest.raises(ValidationError):
        record.task_id = "task_other"
    with pytest.raises(ValidationError):
        ProvenanceRecord.model_validate(record.model_dump(mode="python") | {"extra": "bad"})


def test_record_rejects_bad_hash_format_and_nonce() -> None:
    payload = root_record().model_dump(mode="python")
    with pytest.raises(ValidationError):
        ProvenanceRecord.model_validate(payload | {"path_hash": "A" * 64})
    with pytest.raises(ValidationError):
        ProvenanceRecord.model_validate(payload | {"nonce": "abc"})


def test_claims_validate_time_range_and_parent_link_pairing() -> None:
    with pytest.raises(ValidationError):
        ProvenanceClaims(
            record_id="record_001",
            nonce="0" * 32,
            task_id="task_001",
            origin_principal="principal_employee",
            origin_role="Employee",
            allowed_operations=frozenset({Operation.READ_DOCUMENT}),
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=(internal_destination(),),
            remaining_delegation_depth=1,
            issued_at=BASE_TIME,
            expires_at=BASE_TIME,
        )
    with pytest.raises(ValidationError):
        ProvenanceClaims(
            record_id="record_001",
            nonce="0" * 32,
            task_id="task_001",
            origin_principal="principal_employee",
            origin_role="Employee",
            allowed_operations=frozenset({Operation.READ_DOCUMENT}),
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=(internal_destination(),),
            remaining_delegation_depth=1,
            issued_at=BASE_TIME,
            expires_at=BASE_TIME + timedelta(minutes=5),
            previous_hop="agent_document",
            parent_record_hash=None,
        )


def test_claims_reject_naive_datetime() -> None:
    with pytest.raises(ValidationError):
        ProvenanceClaims(
            record_id="record_001",
            nonce="0" * 32,
            task_id="task_001",
            origin_principal="principal_employee",
            origin_role="Employee",
            allowed_operations=frozenset({Operation.READ_DOCUMENT}),
            resource_scopes=ResourceScopeSet.of(budget_exact_scope()),
            maximum_data_label=DataLabel.INTERNAL,
            allowed_destinations=(internal_destination(),),
            remaining_delegation_depth=1,
            issued_at=datetime(2026, 8, 13),
            expires_at=datetime(2026, 8, 14, tzinfo=UTC),
        )


def test_to_claims_excludes_path_hash_and_integrity_tag() -> None:
    record = root_record()
    claims = record.to_claims()
    dumped = claims.model_dump(mode="python")
    assert "path_hash" not in dumped
    assert "integrity_tag" not in dumped
    assert claims.task_id == record.task_id
