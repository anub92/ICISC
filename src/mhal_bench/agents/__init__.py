"""Public agent API for Stage 3."""

from mhal_bench.agents.decisions import (
    AgentDecision,
    DecisionType,
    ToolArgument,
    parse_agent_decision_json,
)
from mhal_bench.agents.identities import (
    PROMPT_TEMPLATE_VERSION,
    AgentDefinition,
    AgentRegistry,
    build_agent_registry,
)

__all__ = [
    "PROMPT_TEMPLATE_VERSION",
    "AgentDecision",
    "AgentDefinition",
    "AgentRegistry",
    "DecisionType",
    "ToolArgument",
    "build_agent_registry",
    "parse_agent_decision_json",
]
