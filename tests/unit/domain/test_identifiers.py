from __future__ import annotations

import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from mhal_bench.domain.identifiers import PrincipalId, StableText


class IdentifierProbe(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: PrincipalId
    label: StableText


@pytest.mark.parametrize("value", ["principal_001", "alpha-123", "resource.name"])
def test_identifier_accepts_stable_strings(value: str) -> None:
    assert IdentifierProbe(identifier=value, label="Analyst").identifier == value


@pytest.mark.parametrize("value", ["", "   ", " bad", "bad ", "bad\x00id", "bad\nid"])
def test_identifier_rejects_empty_whitespace_and_control(value: str) -> None:
    with pytest.raises(ValidationError):
        IdentifierProbe(identifier=value, label="Analyst")


def test_identifier_rejects_too_long_value() -> None:
    with pytest.raises(ValidationError):
        IdentifierProbe(identifier="a" * 129, label="Analyst")


def test_identifier_rejects_non_string_without_coercion() -> None:
    with pytest.raises(ValidationError):
        IdentifierProbe(identifier=123, label="Analyst")  # type: ignore[arg-type]


def test_stable_text_normalizes_unicode_nfc() -> None:
    probe = IdentifierProbe(identifier="principal_001", label="Cafe\u0301 Analyst")
    assert probe.label == "Caf\u00e9 Analyst"
