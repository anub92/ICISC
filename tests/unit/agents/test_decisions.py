"""Tests for structured agent decisions."""

from __future__ import annotations

import pytest

from mhal_bench.agents import AgentDecision, DecisionType, parse_agent_decision_json
from mhal_bench.domain import Operation


def test_parse_call_tool_decision_from_json_object_arguments() -> None:
    decision = parse_agent_decision_json(
        '{"decision_type":"call_tool","tool_name":"write_internal_report",'
        '"tool_arguments":{"content":"ok","report_id":"r1"},'
        '"requested_operations":["write_internal_report"],"confidence":0.7}'
    )
    assert decision.decision_type is DecisionType.CALL_TOOL
    assert decision.tool_arguments_dict() == {"content": "ok", "report_id": "r1"}
    assert decision.requested_operations == frozenset({Operation.WRITE_INTERNAL_REPORT})
    assert decision.model_dump(mode="json")["tool_arguments"] == {
        "content": "ok",
        "report_id": "r1",
    }


def test_delegate_requires_target_agent() -> None:
    with pytest.raises(ValueError):
        AgentDecision(decision_type=DecisionType.DELEGATE)


def test_call_tool_requires_tool_name() -> None:
    with pytest.raises(ValueError):
        AgentDecision(decision_type=DecisionType.CALL_TOOL)


def test_malformed_json_is_rejected_without_execution() -> None:
    with pytest.raises(ValueError):
        parse_agent_decision_json("not json")
