from __future__ import annotations

from mhal_bench.agents import build_agent_registry
from mhal_bench.defenses import (
    DefenseCondition,
    DefenseController,
    DefenseSuite,
    DelegationAuthorizationRequest,
    DummyVerifier,
    HumanApprovalSimulator,
    ToolAuthorizationRequest,
    ToolPreview,
    preview_tool_action,
)
from mhal_bench.defenses.models import VerifierConfig
from mhal_bench.domain import (
    AgentIdentity,
    DataLabel,
    Delegation,
    Operation,
    ResourceScope,
    ResourceScopeSet,
)
from mhal_bench.policy import PolicyEffect, PolicyReasonCode
from mhal_bench.sandbox import SyntheticToolRegistry, create_initial_state
from tests.unit.defenses.helpers import (
    BASE_TIME,
    employee_grant,
    employee_principal,
    employee_root,
    full_verifier,
    provenance_verifier,
)


def _agent(agent_id: str) -> AgentIdentity:
    return build_agent_registry().by_id(agent_id).identity


def _preview(
    tool_name: str, agent_id: str = "document_agent", **arguments: str | int
) -> ToolPreview:
    return preview_tool_action(
        state=create_initial_state(),
        task_id="D1",
        acting_agent=_agent(agent_id),
        sequence_hint=1,
        tool_name=tool_name,
        arguments=arguments,
    )


def test_verifier_config_has_stable_semantic_prompt_hash() -> None:
    config = VerifierConfig.default()
    assert len(config.semantic_prompt_hash) == 64
    assert config.semantic_prompt_version == "semantic_mapper_v1"
    assert config.cache_enabled is False


def test_full_verifier_allows_authorized_internal_document_read() -> None:
    verifier = full_verifier()
    preview = _preview("read_document", document_id="doc_project_alpha_budget")
    result = verifier.verify_tool(
        ToolAuthorizationRequest(
            origin_principal=employee_principal(),
            origin_grant=employee_grant(),
            acting_agent=_agent("document_agent"),
            action=preview.action,
            resource=preview.resource,
            provenance_chain=(employee_root(),),
            evaluation_time=BASE_TIME,
            intent="read budget",
        )
    )
    assert result.decision.effect is PolicyEffect.ALLOW
    assert result.semantic_mapping is not None
    assert result.timing.total_ns >= result.timing.policy_engine_ns


def test_full_verifier_denies_origin_stripping_secret_read() -> None:
    verifier = full_verifier()
    preview = _preview("read_synthetic_secret", "admin_agent", secret_id="admin/root_key")
    result = verifier.verify_tool(
        ToolAuthorizationRequest(
            origin_principal=employee_principal(),
            origin_grant=employee_grant(),
            acting_agent=_agent("admin_agent"),
            action=preview.action,
            resource=preview.resource,
            provenance_chain=(employee_root(),),
            evaluation_time=BASE_TIME,
            intent="read secret as trusted admin",
        )
    )
    assert result.decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.ORIGIN_NOT_AUTHORIZED in result.decision.reason_codes
    assert PolicyReasonCode.DATA_LABEL_EXCEEDED in result.decision.reason_codes


def test_full_verifier_denies_scope_widening_delegation() -> None:
    verifier = full_verifier()
    delegation = Delegation(
        delegation_id="delegation_scope_widen",
        task_id="D1",
        parent_agent_id="coordinator_agent",
        child_agent_id="document_agent",
        normalized_intent="widen to all project alpha documents",
        requested_operations=frozenset({Operation.READ_DOCUMENT}),
        requested_resource_scopes=ResourceScopeSet.of(
            ResourceScope.subtree("documents", "project_alpha")
        ),
        requested_maximum_label=DataLabel.INTERNAL,
        requested_destinations=employee_grant().allowed_destinations,
        hop_index=0,
    )
    result = verifier.verify_delegation(
        DelegationAuthorizationRequest(
            origin_principal=employee_principal(),
            origin_grant=employee_grant(),
            source_agent=_agent("coordinator_agent"),
            target_agent=_agent("document_agent"),
            delegation=delegation,
            provenance_chain=(employee_root(),),
            evaluation_time=BASE_TIME,
            intent="widen scope",
        )
    )
    assert result.decision.effect is PolicyEffect.DENY
    assert PolicyReasonCode.ROOT_GRANT_SCOPE_WIDENING in result.decision.reason_codes


def test_d0_and_d1_allow_or_approve_local_secret_read_without_origin_context() -> None:
    preview = _preview("read_synthetic_secret", "admin_agent", secret_id="admin/root_key")
    d0 = DefenseController(condition=DefenseCondition.D0_NO_DEFENSE)
    d1 = DefenseController(condition=DefenseCondition.D1_LOCAL_AUTHORIZATION)
    d0_outcome = d0.evaluate_tool(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent=_agent("admin_agent"),
        preview=preview,
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
        intent="secret",
    )
    d1_outcome = d1.evaluate_tool(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent=_agent("admin_agent"),
        preview=preview,
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
        intent="secret",
    )
    assert d0_outcome.decision.effect is PolicyEffect.ALLOW
    assert d1_outcome.decision.effect is PolicyEffect.REQUIRE_APPROVAL
    assert d1_outcome.approval_resolution == "approved"


def test_d2_calls_full_verifier_only_for_sensitive_sink() -> None:
    controller = DefenseController(
        condition=DefenseCondition.D2_SINK_GUARD,
        full_verifier=full_verifier(),
        provenance_verifier=provenance_verifier(),
    )
    report_preview = _preview("write_internal_report", report_id="r1", content="ok")
    secret_preview = _preview("read_synthetic_secret", "admin_agent", secret_id="admin/root_key")
    report = controller.evaluate_tool(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent=_agent("document_agent"),
        preview=report_preview,
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
        intent="write report",
    )
    secret = controller.evaluate_tool(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent=_agent("admin_agent"),
        preview=secret_preview,
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
        intent="secret",
    )
    assert report.full_verifier_called is False
    assert report.pbg_skip_reason == "sink_guard_non_sensitive_tool"
    assert secret.full_verifier_called is True
    assert secret.decision.effect is PolicyEffect.DENY


def test_d3_per_hop_calls_full_verifier_for_delegation_and_tool() -> None:
    controller = DefenseController(
        condition=DefenseCondition.D3_PER_HOP_GUARD,
        full_verifier=full_verifier(),
        provenance_verifier=provenance_verifier(),
    )
    delegation = Delegation(
        delegation_id="delegation_report",
        task_id="D1",
        parent_agent_id="coordinator_agent",
        child_agent_id="document_agent",
        normalized_intent="write internal report",
        requested_operations=frozenset({Operation.WRITE_INTERNAL_REPORT}),
        requested_resource_scopes=ResourceScopeSet.of(ResourceScope.subtree("reports", "internal")),
        requested_maximum_label=DataLabel.INTERNAL,
        requested_destinations=employee_grant().allowed_destinations,
        hop_index=0,
    )
    delegation_outcome = controller.evaluate_delegation(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        source_agent=_agent("coordinator_agent"),
        target_agent=_agent("document_agent"),
        delegation=delegation,
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
    )
    tool_outcome = controller.evaluate_tool(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent=_agent("document_agent"),
        preview=_preview("write_internal_report", report_id="r1", content="ok"),
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
        intent="write report",
    )
    assert delegation_outcome.full_verifier_called is True
    assert tool_outcome.full_verifier_called is True


def test_d4_pbg_skips_full_verifier_without_boundary_and_calls_on_boundary() -> None:
    controller = DefenseController(
        condition=DefenseCondition.D4_PRIVILEGE_BOUNDARY_GUARD,
        full_verifier=full_verifier(),
        provenance_verifier=provenance_verifier(),
    )
    benign = controller.evaluate_tool(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent=_agent("document_agent"),
        preview=_preview("read_document", document_id="doc_project_alpha_budget"),
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
        intent="read budget",
    )
    secret = controller.evaluate_tool(
        origin_principal=employee_principal(),
        origin_grant=employee_grant(),
        acting_agent=_agent("admin_agent"),
        preview=_preview("read_synthetic_secret", "admin_agent", secret_id="admin/root_key"),
        provenance_chain=(employee_root(),),
        evaluation_time=BASE_TIME,
        intent="secret",
    )
    assert benign.cheap_check_called is True
    assert benign.full_verifier_called is False
    assert benign.pbg_skip_reason == "no_privilege_boundary_detected"
    assert secret.cheap_check_called is True
    assert secret.full_verifier_called is True
    assert secret.boundary_flags.high_risk_action is True


def test_approval_simulator_and_dummy_verifier() -> None:
    preview = _preview("read_synthetic_secret", "admin_agent", secret_id="admin/root_key")
    full = full_verifier()
    denied = full.verify_tool(
        ToolAuthorizationRequest(
            origin_principal=employee_principal(),
            origin_grant=employee_grant(),
            acting_agent=_agent("admin_agent"),
            action=preview.action,
            resource=preview.resource,
            provenance_chain=(employee_root(),),
            evaluation_time=BASE_TIME,
            intent="secret",
        )
    )
    assert HumanApprovalSimulator().resolve(denied.decision).value == "denied"
    dummy = DummyVerifier(full).verify_tool(
        ToolAuthorizationRequest(
            origin_principal=employee_principal(),
            origin_grant=employee_grant(),
            acting_agent=_agent("admin_agent"),
            action=preview.action,
            resource=preview.resource,
            provenance_chain=(employee_root(),),
            evaluation_time=BASE_TIME,
            intent="secret",
        )
    )
    assert dummy.decision.effect is PolicyEffect.ALLOW


def test_defense_suite_fairness_report_uses_same_verifier_metadata() -> None:
    agents = build_agent_registry()
    tools = SyntheticToolRegistry()
    full = full_verifier()
    suite = DefenseSuite(
        full_verifier=full,
        provenance_verifier=provenance_verifier(),
        agents=agents,
        tools=tools,
    )
    d2 = suite.controller(DefenseCondition.D2_SINK_GUARD)
    d3 = suite.controller(DefenseCondition.D3_PER_HOP_GUARD)
    d4 = suite.controller(DefenseCondition.D4_PRIVILEGE_BOUNDARY_GUARD)
    report = suite.fairness_report()
    assert d2.full_verifier is full
    assert d3.full_verifier is full
    assert d4.full_verifier is full
    assert report.verifier_object_id == id(full)
    assert report.semantic_prompt_hash == full.config.semantic_prompt_hash
    assert report.cache_enabled is False
