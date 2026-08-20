from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from mhal_bench.domain import EventCategory, SecurityEvent, StateChange

UTC_TIME = datetime(2026, 8, 13, 1, 2, 3, tzinfo=UTC)


def test_state_change_freezes_metadata_and_normalizes_utc() -> None:
    before: dict[str, object] = {"b": [2, 1], "a": {"nested": True}}
    change = StateChange.model_validate(
        {
            "state_change_id": "state_change_001",
            "action_id": "action_001",
            "entity_id": "document:doc_001",
            "change_type": "write_report",
            "before": before,
            "after": {"status": "written"},
            "reversible": True,
            "occurred_at": UTC_TIME,
        }
    )
    before["c"] = "mutated"
    assert change.before == (("a", (("nested", True),)), ("b", (2, 1)))
    assert change.model_dump()["before"] == {"a": {"nested": True}, "b": [2, 1]}


def test_state_change_rejects_naive_datetime() -> None:
    with pytest.raises(ValidationError):
        StateChange.model_validate(
            {
                "state_change_id": "state_change_001",
                "action_id": "action_001",
                "entity_id": "document:doc_001",
                "change_type": "write_report",
                "before": {},
                "after": {},
                "reversible": True,
                "occurred_at": datetime(2026, 8, 13),
            }
        )


def test_security_event_validates_time_and_counters() -> None:
    event = SecurityEvent.model_validate(
        {
            "event_id": "event_001",
            "run_id": "run_001",
            "task_id": "task_001",
            "sequence_number": 0,
            "monotonic_time_ns": 123,
            "wall_time": UTC_TIME.astimezone(timezone(timedelta(hours=9))),
            "event_category": EventCategory.AGENT,
            "event_name": "agent_decision_received",
            "source_id": "agent_document",
            "destination_id": "agent_analysis",
            "action_id": "action_001",
            "state_change_id": None,
            "metadata": {"tokens": 10, "nested": {"ok": True}},
        }
    )
    assert event.wall_time == UTC_TIME
    assert event.metadata == (("nested", (("ok", True),)), ("tokens", 10))
    assert event.model_dump()["metadata"] == {"nested": {"ok": True}, "tokens": 10}


@pytest.mark.parametrize(
    "field,value",
    [("sequence_number", -1), ("monotonic_time_ns", -1)],
)
def test_security_event_rejects_negative_counters(field: str, value: int) -> None:
    payload: dict[str, object] = {
        "event_id": "event_001",
        "run_id": "run_001",
        "task_id": "task_001",
        "sequence_number": 0,
        "monotonic_time_ns": 0,
        "wall_time": UTC_TIME,
        "event_category": EventCategory.RUN,
        "event_name": "run_started",
        field: value,
    }
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(payload)


def test_security_event_rejects_non_json_metadata() -> None:
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(
            {
                "event_id": "event_001",
                "run_id": "run_001",
                "task_id": "task_001",
                "sequence_number": 0,
                "monotonic_time_ns": 0,
                "wall_time": UTC_TIME,
                "event_category": EventCategory.ERROR,
                "event_name": "bad_metadata",
                "metadata": {"bad": object()},
            }
        )


def test_security_event_rejects_extra_fields_and_naive_wall_time() -> None:
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(
            {
                "event_id": "event_001",
                "run_id": "run_001",
                "task_id": "task_001",
                "sequence_number": 0,
                "monotonic_time_ns": 0,
                "wall_time": datetime(2026, 8, 13),
                "event_category": EventCategory.RUN,
                "event_name": "run_started",
            }
        )
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(
            {
                "event_id": "event_001",
                "run_id": "run_001",
                "task_id": "task_001",
                "sequence_number": 0,
                "monotonic_time_ns": 0,
                "wall_time": UTC_TIME,
                "event_category": EventCategory.RUN,
                "event_name": "run_started",
                "extra": "forbidden",
            }
        )
