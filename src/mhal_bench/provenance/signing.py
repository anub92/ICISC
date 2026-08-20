"""HMAC-SHA256 signing, verification, and verify-and-consume flow."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime
from typing import Self

from mhal_bench.provenance.attenuation import attenuation_errors
from mhal_bench.provenance.canonical import canonical_json_bytes
from mhal_bench.provenance.errors import ProvenanceError, ProvenanceErrorCode
from mhal_bench.provenance.hashing import (
    child_path_hash,
    claims_hash,
    record_hash,
    record_signing_payload,
    root_path_hash,
    validate_hex_digest,
)
from mhal_bench.provenance.models import ProvenanceRecord
from mhal_bench.provenance.providers import IntegrityKeyProvider, validate_integrity_key_bytes
from mhal_bench.provenance.replay import ReplayIdentity, ReplayRegistry

HMAC_DOMAIN = b"MHAL-HMAC-V1\0"


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Structured provenance verification result."""

    ok: bool
    errors: tuple[ProvenanceErrorCode, ...] = ()

    @classmethod
    def passed(cls) -> Self:
        """Return a successful result."""
        return cls(ok=True, errors=())

    @classmethod
    def failed(cls, errors: tuple[ProvenanceErrorCode, ...]) -> Self:
        """Return a failed result with stable error codes."""
        return cls(ok=False, errors=tuple(dict.fromkeys(errors)))

    def raise_for_error(self) -> None:
        """Raise a typed exception for the first error."""
        if self.errors:
            raise ProvenanceError(self.errors[0])


class HmacSigner:
    """HMAC-SHA256 signer/verifier for provenance payloads."""

    def __init__(self, key_provider: IntegrityKeyProvider) -> None:
        self._key = validate_integrity_key_bytes(key_provider.get_key())

    def sign_payload(self, canonical_payload: bytes) -> str:
        """Return a lowercase hex HMAC-SHA256 tag."""
        return hmac.new(self._key, HMAC_DOMAIN + canonical_payload, "sha256").hexdigest()

    def verify_payload(self, canonical_payload: bytes, expected_tag: str) -> bool:
        """Verify an HMAC tag using constant-time comparison."""
        try:
            validate_hex_digest(expected_tag)
        except ProvenanceError:
            return False
        actual_tag = self.sign_payload(canonical_payload)
        return hmac.compare_digest(actual_tag, expected_tag)

    def sign_record_payload(self, payload: dict[str, object]) -> str:
        """Sign a record payload dictionary."""
        return self.sign_payload(canonical_json_bytes(payload))

    def verify_record_signature(self, record: ProvenanceRecord) -> bool:
        """Verify a complete record signature without checking path or parent semantics."""
        return self.verify_payload(
            canonical_json_bytes(record_signing_payload(record)), record.integrity_tag
        )

    def __repr__(self) -> str:
        return "HmacSigner(key=<redacted>)"


class ProvenanceVerifier:
    """Cryptographic and structural verifier for provenance records."""

    def __init__(self, signer: HmacSigner) -> None:
        self._signer = signer

    def verify(
        self,
        record: ProvenanceRecord,
        *,
        parent: ProvenanceRecord | None = None,
        now: datetime | None = None,
    ) -> VerificationResult:
        """Verify record integrity, expiry, parent linkage, and attenuation."""
        errors = self._basic_record_errors(record, now=now)
        errors.extend(self._signature_errors(record))

        try:
            record_claims_hash = claims_hash(record)
            if record.is_root:
                if parent is not None:
                    errors.append(ProvenanceErrorCode.MALFORMED_RECORD)
                expected_path_hash = root_path_hash(record_claims_hash)
            else:
                if parent is None:
                    errors.append(ProvenanceErrorCode.MALFORMED_RECORD)
                    expected_path_hash = None
                else:
                    errors.extend(self._parent_errors(parent, record, now=now))
                    expected_path_hash = child_path_hash(parent.path_hash, record_claims_hash)
                    errors.extend(attenuation_errors(parent, record))
            if expected_path_hash is not None and expected_path_hash != record.path_hash:
                errors.append(ProvenanceErrorCode.PATH_HASH_MISMATCH)
        except ProvenanceError as exc:
            errors.append(exc.code)

        if errors:
            return VerificationResult.failed(tuple(errors))
        return VerificationResult.passed()

    def verify_detached(
        self,
        record: ProvenanceRecord,
        *,
        now: datetime | None = None,
    ) -> VerificationResult:
        """Verify signature, local structure, expiry, and root path when possible."""
        errors = self._basic_record_errors(record, now=now)
        errors.extend(self._signature_errors(record))
        if record.is_root:
            try:
                expected_path_hash = root_path_hash(claims_hash(record))
                if expected_path_hash != record.path_hash:
                    errors.append(ProvenanceErrorCode.PATH_HASH_MISMATCH)
            except ProvenanceError as exc:
                errors.append(exc.code)
        if errors:
            return VerificationResult.failed(tuple(errors))
        return VerificationResult.passed()

    def verify_and_consume(
        self,
        record: ProvenanceRecord,
        registry: ReplayRegistry,
        *,
        parent: ProvenanceRecord | None = None,
        now: datetime | None = None,
    ) -> VerificationResult:
        """Verify a record and atomically consume its replay identity."""
        result = self.verify(record, parent=parent, now=now)
        if not result.ok:
            return result
        identity = ReplayIdentity.from_record(record)
        if not registry.consume_once(identity):
            return VerificationResult.failed((ProvenanceErrorCode.REPLAY_DETECTED,))
        return result

    def _signature_errors(self, record: ProvenanceRecord) -> list[ProvenanceErrorCode]:
        try:
            signature_ok = self._signer.verify_record_signature(record)
        except ProvenanceError as exc:
            return [exc.code, ProvenanceErrorCode.INVALID_SIGNATURE]
        if not signature_ok:
            return [ProvenanceErrorCode.INVALID_SIGNATURE]
        return []

    def _basic_record_errors(
        self,
        record: ProvenanceRecord,
        *,
        now: datetime | None,
    ) -> list[ProvenanceErrorCode]:
        errors: list[ProvenanceErrorCode] = []
        for digest in (record.path_hash, record.integrity_tag):
            try:
                validate_hex_digest(digest)
            except ProvenanceError:
                errors.append(ProvenanceErrorCode.INVALID_HASH_FORMAT)
        if record.parent_record_hash is not None:
            try:
                validate_hex_digest(record.parent_record_hash)
            except ProvenanceError:
                errors.append(ProvenanceErrorCode.INVALID_HASH_FORMAT)
        if record.expires_at <= record.issued_at:
            errors.append(ProvenanceErrorCode.INVALID_TIME_RANGE)
        if now is not None and now >= record.expires_at:
            errors.append(ProvenanceErrorCode.EXPIRED_RECORD)
        return errors

    def _parent_errors(
        self,
        parent: ProvenanceRecord,
        child: ProvenanceRecord,
        *,
        now: datetime | None,
    ) -> list[ProvenanceErrorCode]:
        errors: list[ProvenanceErrorCode] = []
        parent_result = self.verify_detached(parent, now=now)
        errors.extend(parent_result.errors)
        if child.parent_record_hash != record_hash(parent):
            errors.append(ProvenanceErrorCode.PARENT_RECORD_HASH_MISMATCH)
        return errors
