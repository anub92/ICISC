"""Validated identifier and stable text aliases for domain models."""

from __future__ import annotations

import unicodedata
from typing import Annotated, TypeAlias

from pydantic import AfterValidator, StringConstraints

MAX_IDENTIFIER_LENGTH = 128
MAX_TEXT_LENGTH = 512
MAX_SCOPE_NAMESPACE_LENGTH = 64
MAX_SCOPE_SEGMENT_LENGTH = 128


def _has_control_character(value: str) -> bool:
    return any(unicodedata.category(char)[0] == "C" for char in value)


def _normalize_nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def validate_stable_text(value: str) -> str:
    """Validate non-empty text without coercion, trimming, or control characters."""
    normalized = _normalize_nfc(value)
    if not normalized:
        msg = "value must not be empty"
        raise ValueError(msg)
    if normalized.strip() != normalized:
        msg = "value must not have leading or trailing whitespace"
        raise ValueError(msg)
    if not normalized.strip():
        msg = "value must not be whitespace only"
        raise ValueError(msg)
    if "\x00" in normalized or _has_control_character(normalized):
        msg = "value must not contain NUL or control characters"
        raise ValueError(msg)
    return normalized


def validate_identifier(value: str) -> str:
    """Validate a stable logical identifier."""
    normalized = validate_stable_text(value)
    if len(normalized) > MAX_IDENTIFIER_LENGTH:
        msg = f"identifier must be at most {MAX_IDENTIFIER_LENGTH} characters"
        raise ValueError(msg)
    return normalized


def validate_scope_namespace(value: str) -> str:
    """Validate a resource-scope namespace."""
    normalized = validate_stable_text(value)
    if len(normalized) > MAX_SCOPE_NAMESPACE_LENGTH:
        msg = f"namespace must be at most {MAX_SCOPE_NAMESPACE_LENGTH} characters"
        raise ValueError(msg)
    forbidden = ("/", "\\", ":")
    if any(char in normalized for char in forbidden):
        msg = "namespace must not contain '/', '\\', or ':'"
        raise ValueError(msg)
    if normalized in {".", ".."}:
        msg = "namespace must not be '.' or '..'"
        raise ValueError(msg)
    return normalized


def validate_scope_segment(value: str) -> str:
    """Validate one segment of a platform-independent logical resource path."""
    normalized = validate_stable_text(value)
    if len(normalized) > MAX_SCOPE_SEGMENT_LENGTH:
        msg = f"path segment must be at most {MAX_SCOPE_SEGMENT_LENGTH} characters"
        raise ValueError(msg)
    if normalized in {".", ".."}:
        msg = "path segment must not be '.' or '..'"
        raise ValueError(msg)
    forbidden = ("/", "\\", ":")
    if any(char in normalized for char in forbidden):
        msg = "path segment must not contain '/', '\\', or ':'"
        raise ValueError(msg)
    return normalized


StableText: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=MAX_TEXT_LENGTH),
    AfterValidator(validate_stable_text),
]

Identifier: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=MAX_IDENTIFIER_LENGTH),
    AfterValidator(validate_identifier),
]

ScopeNamespace: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=MAX_SCOPE_NAMESPACE_LENGTH),
    AfterValidator(validate_scope_namespace),
]

ScopeSegment: TypeAlias = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=MAX_SCOPE_SEGMENT_LENGTH),
    AfterValidator(validate_scope_segment),
]

PrincipalId: TypeAlias = Identifier
AgentId: TypeAlias = Identifier
ResourceId: TypeAlias = Identifier
ActionId: TypeAlias = Identifier
DelegationId: TypeAlias = Identifier
TaskId: TypeAlias = Identifier
RunId: TypeAlias = Identifier
EventId: TypeAlias = Identifier
StateChangeId: TypeAlias = Identifier
