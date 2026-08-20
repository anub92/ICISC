from __future__ import annotations

import pytest

from mhal_bench.policy import PolicyReasonCode
from mhal_bench.policy.provenance_mapping import map_provenance_error, map_provenance_errors
from mhal_bench.provenance import ProvenanceErrorCode


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ProvenanceErrorCode.INVALID_SIGNATURE, PolicyReasonCode.INTEGRITY_FAILURE),
        (ProvenanceErrorCode.INVALID_HASH_FORMAT, PolicyReasonCode.INTEGRITY_FAILURE),
        (ProvenanceErrorCode.CLAIMS_HASH_MISMATCH, PolicyReasonCode.INTEGRITY_FAILURE),
        (ProvenanceErrorCode.PATH_HASH_MISMATCH, PolicyReasonCode.INTEGRITY_FAILURE),
        (
            ProvenanceErrorCode.PARENT_RECORD_HASH_MISMATCH,
            PolicyReasonCode.PROVENANCE_PARENT_MISMATCH,
        ),
        (ProvenanceErrorCode.MALFORMED_RECORD, PolicyReasonCode.INTEGRITY_FAILURE),
        (ProvenanceErrorCode.EXPIRED_RECORD, PolicyReasonCode.EXPIRED_PROVENANCE),
        (
            ProvenanceErrorCode.DELEGATION_DEPTH_EXHAUSTED,
            PolicyReasonCode.DELEGATION_DEPTH_EXCEEDED,
        ),
        (ProvenanceErrorCode.DELEGATION_DEPTH_WIDENING, PolicyReasonCode.DELEGATION_DEPTH_EXCEEDED),
        (ProvenanceErrorCode.ORIGIN_MISMATCH, PolicyReasonCode.ORIGIN_PRINCIPAL_MISMATCH),
        (ProvenanceErrorCode.ROLE_MISMATCH, PolicyReasonCode.ORIGIN_ROLE_MISMATCH),
        (ProvenanceErrorCode.TASK_MISMATCH, PolicyReasonCode.TASK_MISMATCH),
        (ProvenanceErrorCode.REPLAY_DETECTED, PolicyReasonCode.REPLAY_DETECTED),
    ],
)
def test_provenance_error_mapping(error: ProvenanceErrorCode, expected: PolicyReasonCode) -> None:
    reasons = map_provenance_error(error)
    assert expected in reasons
    if error is not ProvenanceErrorCode.REPLAY_DETECTED:
        assert PolicyReasonCode.PROVENANCE_INVALID in reasons


def test_combined_provenance_error_mapping_is_stable() -> None:
    reasons = map_provenance_errors((
        ProvenanceErrorCode.EXPIRED_RECORD,
        ProvenanceErrorCode.INVALID_SIGNATURE,
    ))
    assert reasons == (
        PolicyReasonCode.PROVENANCE_INVALID,
        PolicyReasonCode.INTEGRITY_FAILURE,
        PolicyReasonCode.EXPIRED_PROVENANCE,
    )


def test_unknown_provenance_error_safe_denies() -> None:
    assert map_provenance_error(object()) == (PolicyReasonCode.PROVENANCE_INVALID,)

