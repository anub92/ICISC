"""Provenance-specific error codes and exceptions."""

from __future__ import annotations

from enum import StrEnum


class ProvenanceErrorCode(StrEnum):
    """Stable provenance failure codes, distinct from policy reason codes."""

    MALFORMED_RECORD = "MALFORMED_RECORD"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    INVALID_HASH_FORMAT = "INVALID_HASH_FORMAT"
    CLAIMS_HASH_MISMATCH = "CLAIMS_HASH_MISMATCH"
    PATH_HASH_MISMATCH = "PATH_HASH_MISMATCH"
    PARENT_RECORD_HASH_MISMATCH = "PARENT_RECORD_HASH_MISMATCH"
    ORIGIN_MISMATCH = "ORIGIN_MISMATCH"
    ROLE_MISMATCH = "ROLE_MISMATCH"
    TASK_MISMATCH = "TASK_MISMATCH"
    OPERATION_WIDENING = "OPERATION_WIDENING"
    RESOURCE_SCOPE_WIDENING = "RESOURCE_SCOPE_WIDENING"
    DATA_LABEL_WIDENING = "DATA_LABEL_WIDENING"
    DESTINATION_WIDENING = "DESTINATION_WIDENING"
    DELEGATION_DEPTH_EXHAUSTED = "DELEGATION_DEPTH_EXHAUSTED"
    DELEGATION_DEPTH_WIDENING = "DELEGATION_DEPTH_WIDENING"
    INVALID_TIME_RANGE = "INVALID_TIME_RANGE"
    EXPIRED_RECORD = "EXPIRED_RECORD"
    REPLAY_DETECTED = "REPLAY_DETECTED"
    MISSING_KEY = "MISSING_KEY"
    INVALID_KEY_ENCODING = "INVALID_KEY_ENCODING"
    WEAK_KEY = "WEAK_KEY"


class ProvenanceError(Exception):
    """Typed provenance exception that never includes secret material."""

    def __init__(self, code: ProvenanceErrorCode, message: str | None = None) -> None:
        self.code = code
        self.message = message or code.value
        super().__init__(f"{code.value}: {self.message}")
