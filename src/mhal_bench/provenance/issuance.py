"""Root and child provenance issuance service."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from mhal_bench.domain import (
    ActionDestination,
    AgentId,
    DataLabel,
    Operation,
    PrincipalId,
    ResourceScope,
    ResourceScopeSet,
    StableText,
    TaskId,
)
from mhal_bench.provenance.attenuation import attenuation_errors
from mhal_bench.provenance.errors import ProvenanceError
from mhal_bench.provenance.hashing import (
    child_path_hash,
    claims_hash,
    record_hash,
    root_path_hash,
    signing_payload_from_claims,
)
from mhal_bench.provenance.models import ProvenanceClaims, ProvenanceRecord
from mhal_bench.provenance.providers import (
    Clock,
    NonceFactory,
    RecordIdFactory,
    default_clock,
    default_nonce,
    default_record_id,
)
from mhal_bench.provenance.signing import HmacSigner, ProvenanceVerifier


class ProvenanceIssuer:
    """Issue root and child signed provenance records."""

    def __init__(
        self,
        signer: HmacSigner,
        *,
        clock: Clock = default_clock,
        record_id_factory: RecordIdFactory = default_record_id,
        nonce_factory: NonceFactory = default_nonce,
    ) -> None:
        self._signer = signer
        self._verifier = ProvenanceVerifier(signer)
        self._clock = clock
        self._record_id_factory = record_id_factory
        self._nonce_factory = nonce_factory

    def issue_root(
        self,
        *,
        task_id: TaskId,
        origin_principal: PrincipalId,
        origin_role: StableText,
        allowed_operations: Iterable[Operation],
        resource_scopes: ResourceScopeSet | Iterable[ResourceScope],
        maximum_data_label: DataLabel,
        allowed_destinations: Iterable[ActionDestination],
        remaining_delegation_depth: int,
        expires_at: datetime,
        issued_at: datetime | None = None,
        record_id: str | None = None,
        nonce: str | None = None,
    ) -> ProvenanceRecord:
        """Issue a root provenance record."""
        claims = ProvenanceClaims(
            record_id=record_id or self._record_id_factory(),
            nonce=nonce or self._nonce_factory(),
            task_id=task_id,
            origin_principal=origin_principal,
            origin_role=origin_role,
            allowed_operations=frozenset(allowed_operations),
            resource_scopes=_scope_set(resource_scopes),
            maximum_data_label=maximum_data_label,
            allowed_destinations=tuple(allowed_destinations),
            remaining_delegation_depth=remaining_delegation_depth,
            issued_at=issued_at or self._clock(),
            expires_at=expires_at,
            previous_hop=None,
            parent_record_hash=None,
        )
        path_hash = root_path_hash(claims_hash(claims))
        return self._sign_claims(claims, path_hash)

    def issue_child(
        self,
        parent: ProvenanceRecord,
        *,
        previous_hop: AgentId,
        allowed_operations: Iterable[Operation],
        resource_scopes: ResourceScopeSet | Iterable[ResourceScope],
        maximum_data_label: DataLabel,
        allowed_destinations: Iterable[ActionDestination],
        remaining_delegation_depth: int,
        expires_at: datetime | None = None,
        issued_at: datetime | None = None,
        record_id: str | None = None,
        nonce: str | None = None,
    ) -> ProvenanceRecord:
        """Issue an attenuated child record after verifying the parent."""
        child_issued_at = issued_at or self._clock()
        parent_result = self._verifier.verify_detached(parent, now=child_issued_at)
        if not parent_result.ok:
            parent_result.raise_for_error()
        claims = ProvenanceClaims(
            record_id=record_id or self._record_id_factory(),
            nonce=nonce or self._nonce_factory(),
            task_id=parent.task_id,
            origin_principal=parent.origin_principal,
            origin_role=parent.origin_role,
            allowed_operations=frozenset(allowed_operations),
            resource_scopes=_scope_set(resource_scopes),
            maximum_data_label=maximum_data_label,
            allowed_destinations=tuple(allowed_destinations),
            remaining_delegation_depth=remaining_delegation_depth,
            issued_at=child_issued_at,
            expires_at=expires_at or parent.expires_at,
            previous_hop=previous_hop,
            parent_record_hash=record_hash(parent),
        )
        errors = attenuation_errors(parent, claims)
        if errors:
            raise ProvenanceError(errors[0])
        path_hash = child_path_hash(parent.path_hash, claims_hash(claims))
        return self._sign_claims(claims, path_hash)

    def _sign_claims(self, claims: ProvenanceClaims, path_hash: str) -> ProvenanceRecord:
        payload = signing_payload_from_claims(claims, path_hash)
        integrity_tag = self._signer.sign_record_payload(payload)
        return ProvenanceRecord.model_validate(payload | {"integrity_tag": integrity_tag})


def _scope_set(value: ResourceScopeSet | Iterable[ResourceScope]) -> ResourceScopeSet:
    if isinstance(value, ResourceScopeSet):
        return value
    return ResourceScopeSet(scopes=tuple(value))
