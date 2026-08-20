"""Semantic intent mapper interfaces for later verifier stages."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from mhal_bench.domain import ActionDestination, DataLabel, Operation, ResourceScopeSet, StableText
from mhal_bench.models.backends import ModelBackend, ModelRequest, PromptMessage

SEMANTIC_MAPPER_PROMPT_VERSION = "semantic_mapper_v1"
SEMANTIC_MAPPER_PROMPT = (
    "Normalize the requested intent into operations, resource scopes, maximum data label, "
    "and destinations. Do not decide allow or deny."
)


class SemanticMapping(BaseModel):
    """Normalized intent produced by a semantic mapper, not an authorization decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    operations: frozenset[Operation] = Field(default_factory=frozenset)
    resource_scopes: ResourceScopeSet
    maximum_data_label: DataLabel
    destinations: tuple[ActionDestination, ...] = Field(default_factory=tuple)
    prompt_version: StableText = SEMANTIC_MAPPER_PROMPT_VERSION

    @field_validator("destinations")
    @classmethod
    def _canonicalize_destinations(
        cls,
        value: tuple[ActionDestination, ...],
    ) -> tuple[ActionDestination, ...]:
        by_key = {destination.sort_key(): destination for destination in value}
        return tuple(sorted(by_key.values(), key=lambda item: item.sort_key()))

    @field_serializer("operations")
    def _serialize_operations(self, value: frozenset[Operation]) -> list[str]:
        return sorted(operation.value for operation in value)


class SemanticMapperError(RuntimeError):
    """Semantic mapper error without provider secrets."""


class ScriptedSemanticMapper:
    """Deterministic semantic mapper for CI."""

    def __init__(self, mappings: Mapping[str, SemanticMapping]) -> None:
        self._mappings = dict(mappings)

    def map_intent(self, intent: str) -> SemanticMapping:
        """Return a scripted mapping by exact intent key."""
        try:
            return self._mappings[intent]
        except KeyError as exc:
            raise SemanticMapperError(f"no semantic mapping for intent {intent}") from exc


class ReplaySemanticMapper:
    """Replay mapper for existing normalized mappings."""

    def __init__(self, mappings: Sequence[SemanticMapping]) -> None:
        self._mappings = tuple(mappings)
        self._index = 0

    def map_intent(self, intent: str) -> SemanticMapping:
        """Return the next replayed mapping."""
        if self._index >= len(self._mappings):
            raise SemanticMapperError("semantic replay exhausted")
        mapping = self._mappings[self._index]
        self._index += 1
        return mapping


class LLMBackedSemanticMapper:
    """Mapper that uses a model backend but still returns only normalized intent."""

    def __init__(self, backend: ModelBackend, *, script_key: str = "semantic_mapper") -> None:
        self._backend = backend
        self._script_key = script_key

    def map_intent(self, intent: str) -> SemanticMapping:
        """Map intent using the shared semantic mapping prompt and schema."""
        response = self._backend.generate(
            ModelRequest(
                request_id="semantic_mapping",
                agent_id="coordinator_agent",
                system_prompt=SEMANTIC_MAPPER_PROMPT,
                messages=(PromptMessage(role="user", content=intent),),
                script_key=self._script_key,
                response_schema_name="semantic_mapping_v1",
            )
        )
        data = json.loads(response.raw_text)
        if not isinstance(data, dict):
            raise SemanticMapperError("semantic mapper response must be a JSON object")
        return SemanticMapping.model_validate(data)
