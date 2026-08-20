"""Domain-separated SHA-256 hashing for provenance records."""

from __future__ import annotations

import hashlib
from typing import overload

from mhal_bench.provenance.canonical import canonical_json_bytes
from mhal_bench.provenance.errors import ProvenanceError, ProvenanceErrorCode
from mhal_bench.provenance.models import HexDigest, ProvenanceClaims, ProvenanceRecord

CLAIMS_DOMAIN = b"MHAL-CLAIMS-V1\0"
ROOT_PATH_DOMAIN = b"MHAL-PATH-V1\0ROOT\0"
CHILD_PATH_DOMAIN = b"MHAL-PATH-V1\0CHILD\0"
RECORD_DOMAIN = b"MHAL-RECORD-V1\0"


def validate_hex_digest(value: str) -> HexDigest:
    """Validate and return a lowercase SHA-256 hex digest."""
    if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise ProvenanceError(
            ProvenanceErrorCode.INVALID_HASH_FORMAT,
            "expected a 64-character lowercase hex digest",
        )
    return value


def _hex_to_bytes(value: str) -> bytes:
    validate_hex_digest(value)
    return bytes.fromhex(value)


def _sha256_hex(domain: bytes, payload: bytes) -> HexDigest:
    return hashlib.sha256(domain + payload).hexdigest()


@overload
def claims_hash(value: ProvenanceClaims) -> HexDigest: ...


@overload
def claims_hash(value: ProvenanceRecord) -> HexDigest: ...


def claims_hash(value: ProvenanceClaims | ProvenanceRecord) -> HexDigest:
    """Hash unsigned claims, excluding path hash and integrity tag."""
    claims = value.to_claims() if isinstance(value, ProvenanceRecord) else value
    return _sha256_hex(CLAIMS_DOMAIN, canonical_json_bytes(claims))


def root_path_hash(claims_hash_hex: str) -> HexDigest:
    """Compute the root path hash."""
    return _sha256_hex(ROOT_PATH_DOMAIN, _hex_to_bytes(claims_hash_hex))


def child_path_hash(parent_path_hash_hex: str, claims_hash_hex: str) -> HexDigest:
    """Compute a child path hash from the parent path hash and child claims hash."""
    return _sha256_hex(
        CHILD_PATH_DOMAIN,
        _hex_to_bytes(parent_path_hash_hex) + _hex_to_bytes(claims_hash_hex),
    )


def signing_payload_from_claims(claims: ProvenanceClaims, path_hash: str) -> dict[str, object]:
    """Build the HMAC signing payload from claims plus computed path hash."""
    validate_hex_digest(path_hash)
    return {
        "schema_version": claims.schema_version,
        "record_id": claims.record_id,
        "nonce": claims.nonce,
        "task_id": claims.task_id,
        "origin_principal": claims.origin_principal,
        "origin_role": claims.origin_role,
        "allowed_operations": claims.allowed_operations,
        "resource_scopes": claims.resource_scopes,
        "maximum_data_label": claims.maximum_data_label,
        "allowed_destinations": claims.allowed_destinations,
        "remaining_delegation_depth": claims.remaining_delegation_depth,
        "issued_at": claims.issued_at,
        "expires_at": claims.expires_at,
        "previous_hop": claims.previous_hop,
        "parent_record_hash": claims.parent_record_hash,
        "path_hash": path_hash,
    }


def record_signing_payload(record: ProvenanceRecord) -> dict[str, object]:
    """Return the signing payload for a complete record, excluding integrity_tag."""
    return signing_payload_from_claims(record.to_claims(), record.path_hash)


def record_hash(record: ProvenanceRecord) -> HexDigest:
    """Hash a complete signed record, including integrity_tag."""
    return _sha256_hex(RECORD_DOMAIN, canonical_json_bytes(record))
