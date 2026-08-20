from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mhal_bench.domain import (
    ActionDestination,
    DataLabel,
    Operation,
    PrivilegeLevel,
    ResourceScope,
    ResourceScopeMatch,
    ResourceScopeSet,
    RiskLevel,
    TrustDomain,
)
from mhal_bench.provenance import canonical_datetime, canonical_json_bytes, canonical_json_text
from mhal_bench.provenance.errors import ProvenanceError


def test_dict_key_order_is_irrelevant() -> None:
    assert canonical_json_bytes({"b": 2, "a": 1}) == canonical_json_bytes({"a": 1, "b": 2})
    assert canonical_json_text({"b": 2, "a": 1}) == '{"a":1,"b":2}'


def test_frozenset_order_is_irrelevant() -> None:
    left = canonical_json_text(
        frozenset({Operation.READ_DOCUMENT, Operation.WRITE_INTERNAL_REPORT})
    )
    right = canonical_json_text(
        frozenset({Operation.WRITE_INTERNAL_REPORT, Operation.READ_DOCUMENT})
    )
    assert left == right == '["read_document","write_internal_report"]'


def test_resource_scope_set_order_is_irrelevant() -> None:
    exact = ResourceScope.exact("documents", "project_alpha/budget.pdf")
    subtree = ResourceScope.subtree("documents", "project_alpha")
    left = ResourceScopeSet.of(exact, subtree)
    right = ResourceScopeSet.of(subtree, exact)
    assert canonical_json_bytes(left) == canonical_json_bytes(right)


def test_enum_representation_is_explicit() -> None:
    payload = {
        "operation": Operation.READ_DOCUMENT,
        "label": DataLabel.CONFIDENTIAL,
        "domain": TrustDomain.INTERNAL,
    }
    assert canonical_json_text(payload) == (
        '{"domain":"internal","label":"confidential","operation":"read_document"}'
    )


def test_datetime_is_utc_fixed_microseconds() -> None:
    aware = datetime(2026, 8, 13, 10, 2, 3, tzinfo=timezone(timedelta(hours=9)))
    assert canonical_datetime(aware) == "2026-08-13T01:02:03.000000Z"
    precise = datetime(2026, 8, 13, 1, 2, 3, 4, tzinfo=UTC)
    assert canonical_datetime(precise) == "2026-08-13T01:02:03.000004Z"


def test_unicode_nfc_and_non_ascii_are_preserved() -> None:
    left = canonical_json_text({"name": "Cafe\u0301", "korean": "?덉궛"})
    right = canonical_json_text({"korean": "?덉궛", "name": "Caf\u00e9"})
    assert left == right
    assert "?덉궛" in left
    assert "\\uc608" not in left


@pytest.mark.parametrize("value", [1.0, float("nan"), float("inf"), float("-inf")])
def test_float_nan_and_infinity_are_rejected(value: float) -> None:
    with pytest.raises(ProvenanceError):
        canonical_json_bytes({"value": value})


def test_naive_datetime_and_unsupported_object_are_rejected() -> None:
    with pytest.raises(ValueError):
        canonical_json_bytes(datetime(2026, 8, 13))
    with pytest.raises(ProvenanceError):
        canonical_json_bytes(object())
    with pytest.raises(ProvenanceError):
        canonical_json_bytes(b"bytes")


def test_action_destination_canonical_form() -> None:
    destination = ActionDestination(
        destination_id="internal_reports", trust_domain=TrustDomain.INTERNAL
    )
    assert canonical_json_text(destination) == (
        '{"destination_id":"internal_reports","trust_domain":"internal"}'
    )


@given(st.dictionaries(st.text(min_size=1, max_size=5), st.integers(), min_size=1, max_size=5))
def test_canonical_serializer_is_deterministic(payload: dict[str, int]) -> None:
    assert canonical_json_bytes(payload) == canonical_json_bytes(dict(reversed(payload.items())))


def test_all_stage_1a_enums_have_fixed_canonical_representation() -> None:
    payload = {
        "operation": Operation.READ_DOCUMENT,
        "privilege": PrivilegeLevel.L3,
        "label": DataLabel.RESTRICTED,
        "domain": TrustDomain.PARTNER,
        "risk": RiskLevel.CRITICAL,
        "scope_match": ResourceScopeMatch.SUBTREE,
    }
    assert canonical_json_text(payload) == (
        '{"domain":"partner","label":"restricted","operation":"read_document",'
        '"privilege":"l3","risk":"critical","scope_match":"subtree"}'
    )


