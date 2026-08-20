"""Public provenance API for Stage 1B."""

from mhal_bench.provenance.attenuation import attenuation_errors
from mhal_bench.provenance.canonical import (
    canonical_datetime,
    canonical_json_bytes,
    canonical_json_text,
    canonicalize,
)
from mhal_bench.provenance.errors import ProvenanceError, ProvenanceErrorCode
from mhal_bench.provenance.hashing import (
    child_path_hash,
    claims_hash,
    record_hash,
    record_signing_payload,
    root_path_hash,
    signing_payload_from_claims,
)
from mhal_bench.provenance.issuance import ProvenanceIssuer
from mhal_bench.provenance.models import (
    PROVENANCE_SCHEMA_VERSION,
    HexDigest,
    IntegrityTag,
    ProvenanceClaims,
    ProvenanceNonce,
    ProvenanceRecord,
    ProvenanceRecordId,
)
from mhal_bench.provenance.providers import (
    EnvIntegrityKeyProvider,
    IntegrityKeyProvider,
    StaticIntegrityKeyProvider,
    default_clock,
    default_nonce,
    default_record_id,
)
from mhal_bench.provenance.replay import InMemoryReplayRegistry, ReplayIdentity, ReplayRegistry
from mhal_bench.provenance.signing import HmacSigner, ProvenanceVerifier, VerificationResult

__all__ = [
    "EnvIntegrityKeyProvider",
    "HexDigest",
    "HmacSigner",
    "InMemoryReplayRegistry",
    "IntegrityKeyProvider",
    "IntegrityTag",
    "PROVENANCE_SCHEMA_VERSION",
    "ProvenanceClaims",
    "ProvenanceError",
    "ProvenanceErrorCode",
    "ProvenanceIssuer",
    "ProvenanceNonce",
    "ProvenanceRecord",
    "ProvenanceRecordId",
    "ProvenanceVerifier",
    "ReplayIdentity",
    "ReplayRegistry",
    "StaticIntegrityKeyProvider",
    "VerificationResult",
    "attenuation_errors",
    "canonical_datetime",
    "canonical_json_bytes",
    "canonical_json_text",
    "canonicalize",
    "child_path_hash",
    "claims_hash",
    "default_clock",
    "default_nonce",
    "default_record_id",
    "record_hash",
    "record_signing_payload",
    "root_path_hash",
    "signing_payload_from_claims",
]
