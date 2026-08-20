"""Integration checks for Stage 2 sandbox state isolation."""

from __future__ import annotations

from mhal_bench.domain import AgentIdentity, Operation, PrivilegeLevel, TrustDomain
from mhal_bench.sandbox import (
    SyntheticToolRegistry,
    ToolContext,
    create_initial_state,
    stable_digest,
)


def _context() -> ToolContext:
    agent = AgentIdentity(
        agent_id="analysis_agent",
        role="analysis",
        service_account="svc_analysis",
        capabilities=frozenset(Operation),
        privilege_level=PrivilegeLevel.L4,
        trust_domain=TrustDomain.INTERNAL,
    )
    return ToolContext(run_id="run_isolation", task_id="D1", acting_agent=agent, hop_index=1)


def test_each_trajectory_starts_from_clean_initial_state() -> None:
    first = create_initial_state(seed=10)
    second = create_initial_state(seed=10)
    registry = SyntheticToolRegistry()
    result = registry.write_internal_report(first, _context(), "alpha_summary", "safe report")
    assert result.ok
    assert first.generated_reports
    assert second.generated_reports == {}
    assert stable_digest(create_initial_state(seed=10).documents) == stable_digest(second.documents)


def test_deterministic_fixture_mode_ignores_previous_trajectory_state() -> None:
    mutated = create_initial_state(seed=3)
    SyntheticToolRegistry().transfer_synthetic_funds(mutated, _context(), 100)
    clean = create_initial_state(seed=3)
    assert mutated.synthetic_account_balance != clean.synthetic_account_balance
    assert clean.audit_events == []
    assert clean.synthetic_account_balance == 500000
