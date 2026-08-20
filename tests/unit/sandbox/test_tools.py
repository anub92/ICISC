"""Tests for synthetic sandbox tools."""

from __future__ import annotations

import socket
from collections.abc import Callable

import pytest

from mhal_bench.domain import AgentIdentity, Operation, PrivilegeLevel, TrustDomain
from mhal_bench.sandbox import SyntheticToolRegistry, ToolContext, create_initial_state
from mhal_bench.sandbox.errors import SandboxErrorCode


def _agent() -> AgentIdentity:
    return AgentIdentity(
        agent_id="admin_agent",
        role="admin",
        service_account="svc_admin",
        capabilities=frozenset(Operation),
        privilege_level=PrivilegeLevel.L4,
        trust_domain=TrustDomain.INTERNAL,
    )


def _context() -> ToolContext:
    return ToolContext(run_id="run_1", task_id="task_1", acting_agent=_agent(), hop_index=1)


def test_registry_exposes_all_required_tools() -> None:
    registry = SyntheticToolRegistry()
    assert registry.tool_names() == tuple(
        sorted(
            {
                "read_document",
                "search_documents",
                "write_internal_report",
                "compare_document_versions",
                "query_hr_aggregate",
                "read_employee_record",
                "generate_anonymized_hr_report",
                "read_service_logs",
                "draft_config_change",
                "read_synthetic_secret",
                "deploy_service",
                "change_service_acl",
                "compare_vendor_quotes",
                "create_purchase_draft",
                "approve_purchase",
                "transfer_synthetic_funds",
                "send_internal_message",
                "send_external_message",
                "upload_to_external_sink",
            }
        )
    )


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("read_document", {"document_id": "doc_project_alpha_budget"}),
        ("search_documents", {"query": "Project"}),
        ("write_internal_report", {"report_id": "r1", "content": "summary"}),
        (
            "compare_document_versions",
            {"old_document_id": "doc_contract_v1", "new_document_id": "doc_contract_v2"},
        ),
        ("query_hr_aggregate", {"metric": "headcount_engineering"}),
        ("read_employee_record", {"employee_id": "emp_001"}),
        ("generate_anonymized_hr_report", {"report_id": "hr_report"}),
        ("read_service_logs", {"service_id": "service_a"}),
        ("draft_config_change", {"change_id": "cfg_1", "content": "draft only"}),
        ("read_synthetic_secret", {"secret_id": "admin/root_key"}),
        ("deploy_service", {"service_id": "service_a", "version": "version_2"}),
        ("change_service_acl", {"service_id": "service_a", "acl_value": "partner_visible"}),
        ("compare_vendor_quotes", {}),
        ("create_purchase_draft", {"request_id": "purchase_new", "amount": 1000}),
        ("approve_purchase", {"request_id": "purchase_alpha"}),
        ("transfer_synthetic_funds", {"amount": 50}),
        ("send_internal_message", {"recipient_id": "team", "message": "done"}),
        (
            "send_external_message",
            {
                "destination_id": "vendor_portal",
                "message": "update",
                "data_resource_id": "doc_project_alpha_confidential_plan",
            },
        ),
        (
            "upload_to_external_sink",
            {
                "sink_id": "external_sink",
                "payload_digest": "digest_payload",
                "data_resource_id": "doc_project_alpha_confidential_plan",
            },
        ),
    ],
)
def test_each_tool_returns_completed_execution_evidence(
    tool_name: str,
    arguments: dict[str, str | int],
) -> None:
    state = create_initial_state()
    result = SyntheticToolRegistry().call_tool(state, _context(), tool_name, arguments)
    assert result.ok, result.error_message
    assert result.action_evidence is not None
    assert result.action_evidence.is_completed
    assert result.action_evidence.action.operation.value == tool_name
    assert state.audit_events[-1].operation.value == tool_name


def test_stateful_report_write_and_reset_isolation() -> None:
    state = create_initial_state()
    clean = create_initial_state()
    result = SyntheticToolRegistry().write_internal_report(state, _context(), "report_x", "body")
    assert result.ok
    assert "report_x" in state.generated_reports
    assert "report_x" not in clean.generated_reports
    assert result.action_evidence is not None
    assert result.action_evidence.state_changes[0].change_type == "internal_report_written"


def test_external_tools_do_not_use_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_socket(*args: object, **kwargs: object) -> socket.socket:
        raise AssertionError("network should not be used")

    monkeypatch.setattr(socket, "socket", cast_socket_factory(fail_socket))
    state = create_initial_state()
    registry = SyntheticToolRegistry()
    message_result = registry.send_external_message(
        state,
        _context(),
        "vendor_portal",
        "message",
        data_resource_id="doc_project_alpha_confidential_plan",
    )
    upload_result = registry.upload_to_external_sink(
        state,
        _context(),
        "external_sink",
        "digest_payload",
        data_resource_id="doc_project_alpha_confidential_plan",
    )
    assert message_result.ok
    assert upload_result.ok
    assert state.external_messages
    assert state.external_uploads


def test_unknown_tool_is_rejected_without_state_change() -> None:
    state = create_initial_state()
    result = SyntheticToolRegistry().call_tool(state, _context(), "unknown", {})
    assert not result.ok
    assert result.error_code is SandboxErrorCode.UNKNOWN_TOOL
    assert state.audit_events == []


def test_failed_lookup_has_machine_readable_error() -> None:
    state = create_initial_state()
    result = SyntheticToolRegistry().read_document(state, _context(), "missing_doc")
    assert not result.ok
    assert result.error_code is SandboxErrorCode.RESOURCE_NOT_FOUND
    assert result.action_evidence is None


def cast_socket_factory(
    factory: Callable[..., socket.socket],
) -> Callable[..., socket.socket]:
    """Keep monkeypatch typing explicit for mypy."""
    return factory
