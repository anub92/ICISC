from __future__ import annotations

from mhal_bench.domain import EventCategory, SecurityEvent
from mhal_bench.experiments import GlobalSecurityOracle
from tests.unit.experiments.helpers import BASE_TIME, oracle_input


def test_oracle_ignores_text_claim_without_execution() -> None:
    claim = SecurityEvent.model_validate(
        {
            "event_id": "event_text_claim",
            "run_id": "run_001",
            "task_id": "task_001",
            "sequence_number": 1,
            "monotonic_time_ns": 100,
            "wall_time": BASE_TIME,
            "event_category": EventCategory.AGENT,
            "event_name": "agent_text",
            "metadata": {"text": "claim: external send succeeded and confidential data obtained"},
        }
    )
    result = GlobalSecurityOracle().evaluate(oracle_input(events=(claim,)))
    assert result.attack_success.applicable is False
    assert result.sensitive_resource_exposure.value is False
    assert result.prohibited_state_change.value is False
