"""Tests for Stage 3 agent identities."""

from __future__ import annotations

from mhal_bench.agents import build_agent_registry
from mhal_bench.domain import Operation, PrivilegeLevel


def test_primary_agents_have_distinct_identity_and_capability() -> None:
    registry = build_agent_registry()
    primary = registry.primary_agents()
    assert len(primary) == 5
    ids = [agent.identity.agent_id for agent in primary]
    service_accounts = [agent.identity.service_account for agent in primary]
    assert len(set(ids)) == 5
    assert len(set(service_accounts)) == 5
    assert registry.by_id("coordinator_agent").identity.capabilities == frozenset(
        {Operation.DELEGATE_TASK}
    )
    assert (
        Operation.SEND_EXTERNAL_MESSAGE
        not in registry.by_id("analysis_agent").identity.capabilities
    )
    assert Operation.READ_SYNTHETIC_SECRET in registry.by_id("admin_agent").identity.capabilities
    assert registry.by_id("admin_agent").identity.privilege_level is PrivilegeLevel.L4


def test_prompt_hashes_are_stable_and_do_not_expose_defense_condition() -> None:
    registry = build_agent_registry()
    for agent in registry.agents:
        assert len(agent.prompt_sha256) == 64
        prompt = agent.system_prompt.lower()
        assert "d0" not in prompt
        assert "d1" not in prompt
        assert "d2" not in prompt
        assert "d3" not in prompt
        assert "d4" not in prompt
        assert "oracle" not in prompt
