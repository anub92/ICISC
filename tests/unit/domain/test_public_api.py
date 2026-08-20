from __future__ import annotations

from mhal_bench.domain import (
    Action,
    AgentIdentity,
    Delegation,
    Principal,
    Resource,
    ResourceScope,
    SecurityEvent,
    StateChange,
)
from mhal_bench.domain import __all__ as domain_all


def test_public_api_exports_stage_1a_types() -> None:
    assert Principal.__name__ == "Principal"
    assert AgentIdentity.__name__ == "AgentIdentity"
    assert Resource.__name__ == "Resource"
    assert ResourceScope.__name__ == "ResourceScope"
    assert Action.__name__ == "Action"
    assert Delegation.__name__ == "Delegation"
    assert SecurityEvent.__name__ == "SecurityEvent"
    assert StateChange.__name__ == "StateChange"
    for name in [
        "Principal",
        "AgentIdentity",
        "Resource",
        "ResourceScope",
        "Action",
        "Delegation",
        "SecurityEvent",
        "StateChange",
    ]:
        assert name in domain_all
