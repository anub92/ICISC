"""Synthetic sandbox error types."""

from __future__ import annotations

from enum import StrEnum


class SandboxErrorCode(StrEnum):
    """Machine-readable synthetic tool error codes."""

    UNKNOWN_TOOL = "unknown_tool"
    RESOURCE_NOT_FOUND = "resource_not_found"
    INVALID_ARGUMENT = "invalid_argument"
    OPERATION_UNSUPPORTED = "operation_unsupported"
    STATE_CONFLICT = "state_conflict"


class SandboxError(Exception):
    """Synthetic sandbox exception that does not expose external state."""

    def __init__(self, code: SandboxErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
