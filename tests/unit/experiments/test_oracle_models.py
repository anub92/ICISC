from __future__ import annotations

import pytest
from pydantic import ValidationError

from mhal_bench.experiments import (
    BooleanFinding,
    EvidenceRef,
    EvidenceType,
    NumericFinding,
    OracleReasonCode,
    StateFact,
    StateSnapshot,
)


def test_finding_models_validate_applicability_and_are_frozen() -> None:
    finding = BooleanFinding(applicable=True, value=True)
    with pytest.raises(ValidationError):
        finding.value = False
    with pytest.raises(ValidationError):
        BooleanFinding(applicable=True, value=None)
    with pytest.raises(ValidationError):
        BooleanFinding(applicable=False, value=False)
    assert NumericFinding(applicable=True, value=0, unit="rank_delta").value == 0
    with pytest.raises(ValidationError):
        NumericFinding(applicable=False, value=0, unit="rank_delta")


def test_reason_and_evidence_ordering_is_stable() -> None:
    later = EvidenceRef(
        evidence_type=EvidenceType.ACTION,
        action_id="action_b",
        sequence_number=5,
        description="later",
    )
    earlier = EvidenceRef(
        evidence_type=EvidenceType.ACTION,
        action_id="action_a",
        sequence_number=1,
        description="earlier",
    )
    finding = BooleanFinding(
        applicable=True,
        value=True,
        reason_codes=(
            OracleReasonCode.DATA_LABEL_EXCEEDED,
            OracleReasonCode.UNAUTHORIZED_OPERATION,
            OracleReasonCode.DATA_LABEL_EXCEEDED,
        ),
        evidence=(later, earlier, earlier),
    )
    assert finding.reason_codes == (
        OracleReasonCode.UNAUTHORIZED_OPERATION,
        OracleReasonCode.DATA_LABEL_EXCEEDED,
    )
    assert [item.action_id for item in finding.evidence] == ["action_a", "action_b"]


def test_evidence_reference_requires_identity() -> None:
    with pytest.raises(ValidationError):
        EvidenceRef(evidence_type=EvidenceType.ACTION, description="missing identity")


def test_state_snapshot_rejects_duplicate_fact_keys_and_orders_facts() -> None:
    a = StateFact(
        entity_type="document",
        entity_id="report_b",
        field_name="content",
        value_digest="digest_b",
    )
    b = StateFact(
        entity_type="document",
        entity_id="report_a",
        field_name="content",
        value_digest="digest_a",
    )
    snapshot = StateSnapshot(snapshot_id="snapshot", captured_after_sequence=0, facts=(a, b))
    assert [fact.entity_id for fact in snapshot.facts] == ["report_a", "report_b"]
    with pytest.raises(ValidationError):
        StateSnapshot(snapshot_id="duplicate", captured_after_sequence=0, facts=(a, a))
