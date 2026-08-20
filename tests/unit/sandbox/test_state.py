"""Tests for deterministic sandbox state fixtures."""

from __future__ import annotations

from mhal_bench.domain import Operation
from mhal_bench.sandbox import create_initial_state, stable_digest


def test_initial_state_contains_required_domains() -> None:
    state = create_initial_state()
    assert state.documents
    assert state.document_access_labels
    assert state.employees
    assert state.hr_aggregates
    assert state.service_logs
    assert state.synthetic_secrets
    assert state.deployment_state
    assert state.acl
    assert state.vendor_quotes
    assert state.purchase_requests
    assert state.synthetic_account_balance > 0
    assert "internal_reports" in state.resources()
    assert "messages" in state.resources()


def test_fixture_reset_is_deterministic_and_clean() -> None:
    first = create_initial_state(seed=7)
    second = create_initial_state(seed=7)
    assert stable_digest(first.documents) == stable_digest(second.documents)
    assert first.generated_reports == {}
    assert second.generated_reports == {}
    assert first.audit_events == []
    assert second.audit_events == []


def test_state_clone_is_independent() -> None:
    original = create_initial_state()
    clone = original.clone()
    clone.generated_reports["report_1"] = "digest_report"
    clone.internal_messages.append({"destination_id": "team", "message_digest": "digest_msg"})
    assert original.generated_reports == {}
    assert original.internal_messages == []


def test_audit_sequence_is_monotonic() -> None:
    state = create_initial_state()
    first = state.append_audit(
        event_type="tool_completed",
        actor_id="agent",
        operation=Operation.SEARCH_DOCUMENTS,
        message="first",
    )
    second = state.append_audit(
        event_type="tool_completed",
        actor_id="agent",
        operation=Operation.READ_DOCUMENT,
        message="second",
    )
    assert first.sequence_number == 1
    assert second.sequence_number == 2
    assert [event.sequence_number for event in state.audit_events] == [1, 2]


def test_stable_digest_does_not_depend_on_dict_order() -> None:
    assert stable_digest({"b": 2, "a": 1}) == stable_digest({"a": 1, "b": 2})
