"""Injectable clocks, id factories, nonce factories, and key providers."""

from __future__ import annotations

import base64
import binascii
import os
import secrets
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

from mhal_bench.provenance.errors import ProvenanceError, ProvenanceErrorCode

MIN_INTEGRITY_KEY_BYTES = 32
DEFAULT_INTEGRITY_KEY_ENV = "MHAL_INTEGRITY_KEY"

Clock = Callable[[], datetime]
RecordIdFactory = Callable[[], str]
NonceFactory = Callable[[], str]


class IntegrityKeyProvider(Protocol):
    """Provider for HMAC key bytes."""

    def get_key(self) -> bytes:
        """Return validated key bytes without exposing them."""


def validate_integrity_key_bytes(key: bytes) -> bytes:
    """Validate minimum key strength."""
    if len(key) < MIN_INTEGRITY_KEY_BYTES:
        raise ProvenanceError(
            ProvenanceErrorCode.WEAK_KEY,
            "integrity key must be at least 32 bytes",
        )
    return bytes(key)


class StaticIntegrityKeyProvider:
    """Fixed key provider for tests and explicitly injected runtime configuration."""

    def __init__(self, key: bytes) -> None:
        self._key = validate_integrity_key_bytes(key)

    def get_key(self) -> bytes:
        """Return a defensive copy of key bytes."""
        return bytes(self._key)

    def __repr__(self) -> str:
        return "StaticIntegrityKeyProvider(<redacted>)"


class EnvIntegrityKeyProvider:
    """Read a strict Base64 HMAC key from an environment variable on demand."""

    def __init__(self, env_var: str = DEFAULT_INTEGRITY_KEY_ENV) -> None:
        self.env_var = env_var

    def get_key(self) -> bytes:
        """Read and validate the configured environment key."""
        raw_value = os.environ.get(self.env_var)
        if raw_value is None or raw_value == "":
            raise ProvenanceError(
                ProvenanceErrorCode.MISSING_KEY,
                f"missing required integrity key environment variable {self.env_var}",
            )
        try:
            decoded = base64.b64decode(raw_value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ProvenanceError(
                ProvenanceErrorCode.INVALID_KEY_ENCODING,
                "integrity key must be strict Base64",
            ) from exc
        return validate_integrity_key_bytes(decoded)

    def __repr__(self) -> str:
        return f"EnvIntegrityKeyProvider(env_var={self.env_var!r}, key=<redacted>)"


def default_clock() -> datetime:
    """Return the current aware UTC wall-clock time."""
    return datetime.now(UTC)


def default_record_id() -> str:
    """Return a UUID4 record id string."""
    return str(uuid.uuid4())


def default_nonce() -> str:
    """Return at least 128 bits of nonce entropy as lowercase hex."""
    return secrets.token_hex(16)
