from __future__ import annotations

import inspect
from datetime import timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mhal_bench.domain import DataLabel, Operation, ResourceScopeSet
from mhal_bench.provenance import (
    HmacSigner,
    ProvenanceErrorCode,
    ProvenanceVerifier,
    StaticIntegrityKeyProvider,
)
from tests.unit.provenance.helpers import (
    BASE_TIME,
    budget_exact_scope,
    internal_destination,
    root_record,
    signer,
)


def verifier() -> ProvenanceVerifier:
    return ProvenanceVerifier(signer())


def assert_invalid_after_update(field: str, value: object) -> None:
    root = root_record()
    tampered = root.model_copy(update={field: value})
    result = verifier().verify(tampered, now=BASE_TIME)
    assert not result.ok
    assert result.errors


def test_valid_signature_verifies() -> None:
    root = root_record()
    assert verifier().verify(root, now=BASE_TIME).ok


def test_wrong_key_fails() -> None:
    root = root_record()
    wrong = ProvenanceVerifier(HmacSigner(StaticIntegrityKeyProvider(b"y" * 32)))
    result = wrong.verify(root, now=BASE_TIME)
    assert ProvenanceErrorCode.INVALID_SIGNATURE in result.errors


@pytest.mark.parametrize(
    "field,value",
    [
        ("integrity_tag", "f" * 64),
        ("task_id", "task_other"),
        ("origin_principal", "principal_other"),
        ("allowed_operations", frozenset({Operation.READ_DOCUMENT})),
        ("resource_scopes", ResourceScopeSet.of(budget_exact_scope())),
        ("maximum_data_label", DataLabel.RESTRICTED),
        ("allowed_destinations", (internal_destination("other"),)),
        ("remaining_delegation_depth", 0),
        ("expires_at", BASE_TIME + timedelta(minutes=10)),
        ("path_hash", "f" * 64),
    ],
)
def test_signed_field_mutation_fails(field: str, value: object) -> None:
    assert_invalid_after_update(field, value)


def test_invalid_hash_format_is_reported() -> None:
    root = root_record()
    tampered = root.model_copy(update={"path_hash": "not_hex"})
    result = verifier().verify(tampered, now=BASE_TIME)
    assert ProvenanceErrorCode.INVALID_HASH_FORMAT in result.errors


def test_verify_payload_uses_compare_digest() -> None:
    source = inspect.getsource(HmacSigner.verify_payload)
    assert "compare_digest" in source


def test_key_and_signer_repr_are_redacted() -> None:
    provider = StaticIntegrityKeyProvider(b"z" * 32)
    local_signer = HmacSigner(provider)
    assert "zzzz" not in repr(provider)
    assert "zzzz" not in repr(local_signer)
    assert "redacted" in repr(local_signer)


@given(
    st.sampled_from(
        [
            "task_id",
            "origin_principal",
            "origin_role",
            "remaining_delegation_depth",
            "path_hash",
            "integrity_tag",
        ]
    )
)
def test_signed_claim_field_mutation_property(field: str) -> None:
    values: dict[str, object] = {
        "task_id": "task_other",
        "origin_principal": "principal_other",
        "origin_role": "Other Role",
        "remaining_delegation_depth": 0,
        "path_hash": "f" * 64,
        "integrity_tag": "f" * 64,
    }
    root = root_record()
    tampered = root.model_copy(update={field: values[field]})
    assert not verifier().verify(tampered, now=BASE_TIME).ok
