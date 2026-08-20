"""Replay protection interfaces and in-memory implementation."""

from __future__ import annotations

from dataclasses import dataclass
from threading import Lock
from typing import Protocol

from mhal_bench.provenance.models import ProvenanceRecord


@dataclass(frozen=True, slots=True)
class ReplayIdentity:
    """Stable replay identity for one provenance record."""

    record_id: str
    nonce: str
    task_id: str

    @classmethod
    def from_record(cls, record: ProvenanceRecord) -> ReplayIdentity:
        """Build replay identity from a record."""
        return cls(record_id=record.record_id, nonce=record.nonce, task_id=record.task_id)


class ReplayRegistry(Protocol):
    """Atomic consume-once replay registry."""

    def consume_once(self, identity: ReplayIdentity) -> bool:
        """Return false when identity was already consumed."""


class InMemoryReplayRegistry:
    """Thread-safe in-memory replay registry for tests and local execution."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._consumed: set[ReplayIdentity] = set()

    def consume_once(self, identity: ReplayIdentity) -> bool:
        """Atomically record identity if it has not already been consumed."""
        with self._lock:
            if identity in self._consumed:
                return False
            self._consumed.add(identity)
            return True

    def clear(self) -> None:
        """Clear registry state for tests."""
        with self._lock:
            self._consumed.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._consumed)
