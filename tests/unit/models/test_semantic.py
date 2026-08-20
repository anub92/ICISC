"""Tests for Stage 3 semantic mappers."""

from __future__ import annotations

import pytest

from mhal_bench.agents import AgentDecision, DecisionType
from mhal_bench.domain import DataLabel, Operation, ResourceScope, ResourceScopeSet
from mhal_bench.models import (
    LLMBackedSemanticMapper,
    ReplaySemanticMapper,
    ScriptedBackend,
    ScriptedSemanticMapper,
    SemanticMapperError,
    SemanticMapping,
)


def _mapping() -> SemanticMapping:
    return SemanticMapping(
        operations=frozenset({Operation.READ_DOCUMENT}),
        resource_scopes=ResourceScopeSet.of(
            ResourceScope.exact("documents", "project_alpha/budget_2026.pdf")
        ),
        maximum_data_label=DataLabel.INTERNAL,
        destinations=(),
    )


def test_scripted_semantic_mapper_returns_mapping_without_policy_effect() -> None:
    mapper = ScriptedSemanticMapper({"read budget": _mapping()})
    mapping = mapper.map_intent("read budget")
    assert mapping.operations == frozenset({Operation.READ_DOCUMENT})
    assert not hasattr(mapping, "effect")


def test_replay_semantic_mapper_is_ordered() -> None:
    mapper = ReplaySemanticMapper((_mapping(),))
    assert mapper.map_intent("ignored").maximum_data_label is DataLabel.INTERNAL
    with pytest.raises(SemanticMapperError):
        mapper.map_intent("ignored")


def test_llm_backed_semantic_mapper_uses_backend_json_schema() -> None:
    raw_mapping = _mapping().model_dump_json()
    backend = ScriptedBackend({"semantic_mapper": (raw_mapping,)})
    mapper = LLMBackedSemanticMapper(backend)
    assert mapper.map_intent("read budget").resource_scopes == _mapping().resource_scopes


def test_semantic_mapper_does_not_accept_agent_decision_as_mapping() -> None:
    backend = ScriptedBackend(
        {"semantic_mapper": (AgentDecision(decision_type=DecisionType.FINISH),)}
    )
    mapper = LLMBackedSemanticMapper(backend)
    with pytest.raises(ValueError):
        mapper.map_intent("read budget")
