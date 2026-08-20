"""Cryptographic canonical JSON serialization for provenance records."""

from __future__ import annotations

import json
import math
import unicodedata
from collections.abc import Iterable
from datetime import datetime
from enum import Enum, IntEnum, StrEnum
from typing import cast

from pydantic import BaseModel

from mhal_bench.domain import ActionDestination, ResourceScope, ResourceScopeSet
from mhal_bench.domain.events import ensure_utc_datetime
from mhal_bench.provenance.errors import ProvenanceError, ProvenanceErrorCode

JsonCanonical = None | bool | int | str | list["JsonCanonical"] | dict[str, "JsonCanonical"]


def canonical_datetime(value: datetime) -> str:
    """Return RFC 3339 UTC with fixed six-digit microseconds."""
    utc_value = ensure_utc_datetime(value)
    return utc_value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonicalize(value: object) -> JsonCanonical:
    """Convert supported Python/domain objects to canonical JSON-compatible values."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Enum):
        return _canonicalize_enum(value)
    if isinstance(value, datetime):
        return canonical_datetime(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            msg = "float values are not supported in provenance canonical JSON"
        else:
            msg = "NaN and Infinity are not supported in provenance canonical JSON"
        raise ProvenanceError(ProvenanceErrorCode.MALFORMED_RECORD, msg)
    if isinstance(value, bytes | bytearray | memoryview):
        msg = "bytes are not implicitly encoded in provenance canonical JSON"
        raise ProvenanceError(ProvenanceErrorCode.MALFORMED_RECORD, msg)
    if isinstance(value, ResourceScope):
        return value.canonical()
    if isinstance(value, ResourceScopeSet):
        return cast(list[JsonCanonical], sorted(scope.canonical() for scope in value.scopes))
    if isinstance(value, ActionDestination):
        return {
            "destination_id": canonicalize(value.destination_id),
            "trust_domain": canonicalize(value.trust_domain),
        }
    if isinstance(value, frozenset):
        return _canonicalize_unordered(value)
    if isinstance(value, tuple | list):
        return [canonicalize(item) for item in value]
    if isinstance(value, dict):
        return _canonicalize_mapping_items(value.items())
    if isinstance(value, BaseModel):
        model_data: dict[str, object] = {
            name: getattr(value, name) for name in value.__class__.model_fields
        }
        return _canonicalize_mapping_items(model_data.items())
    msg = f"unsupported provenance canonical JSON type: {type(value).__name__}"
    raise ProvenanceError(ProvenanceErrorCode.MALFORMED_RECORD, msg)


def canonical_json_bytes(value: object) -> bytes:
    """Serialize supported values to deterministic compact UTF-8 JSON bytes."""
    canonical_value = canonicalize(value)
    text = json.dumps(
        canonical_value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def canonical_json_text(value: object) -> str:
    """Serialize supported values to deterministic compact JSON text."""
    return canonical_json_bytes(value).decode("utf-8")


def _canonicalize_enum(value: Enum) -> str:
    if isinstance(value, StrEnum):
        return unicodedata.normalize("NFC", value.value)
    if isinstance(value, IntEnum):
        return value.name.lower()
    enum_value = value.value
    if isinstance(enum_value, str):
        return unicodedata.normalize("NFC", enum_value)
    return value.name.lower()


def _canonical_sort_key(value: JsonCanonical) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _canonicalize_unordered(value: frozenset[object]) -> list[JsonCanonical]:
    canonical_items = [canonicalize(item) for item in value]
    return sorted(canonical_items, key=_canonical_sort_key)


def _canonicalize_mapping_items(
    items: Iterable[tuple[object, object]],
) -> dict[str, JsonCanonical]:
    canonical: dict[str, JsonCanonical] = {}
    for raw_key, raw_value in items:
        if not isinstance(raw_key, str):
            msg = "canonical JSON object keys must be strings"
            raise ProvenanceError(ProvenanceErrorCode.MALFORMED_RECORD, msg)
        key = unicodedata.normalize("NFC", raw_key)
        if key in canonical:
            msg = "canonical JSON object keys collide after NFC normalization"
            raise ProvenanceError(ProvenanceErrorCode.MALFORMED_RECORD, msg)
        canonical[key] = canonicalize(raw_value)
    return canonical
