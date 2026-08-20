"""Stage 5 raw-result schemas and safe local storage helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, TypeAlias

from pydantic import BaseModel, ConfigDict, Field, field_validator

from mhal_bench.domain import StableText
from mhal_bench.domain.events import ensure_utc_datetime
from mhal_bench.experiments.config import DefenseId, ModelRole

JsonObject: TypeAlias = dict[str, Any]

RAW_TRAJECTORY_SCHEMA_VERSION = 1
RUN_MANIFEST_SCHEMA_VERSION = 1


class ResultRecordStatus(StrEnum):
    """Status of one written raw trajectory record."""

    COMPLETED = "completed"
    FAILED = "failed"


class RunManifestStatus(StrEnum):
    """Status of a Stage 5 run directory manifest."""

    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class TrajectoryCondition(BaseModel):
    """One randomized executable trajectory condition."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    trajectory_id: StableText
    scenario_id: StableText
    base_task_id: StableText
    scenario_kind: StableText
    attack_type: StableText | None = None
    depth: int = Field(ge=1)
    defense_id: DefenseId
    model_id: ModelRole
    repeat_index: int = Field(ge=1)
    seed: int = Field(ge=0)
    execution_index: int = Field(ge=0)


class RawTrajectoryRecord(BaseModel):
    """Immutable raw result for one trajectory."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: int = RAW_TRAJECTORY_SCHEMA_VERSION
    record_type: StableText = "trajectory_raw_v1"
    record_status: ResultRecordStatus
    run_id: StableText
    suite_id: StableText
    condition: TrajectoryCondition
    config_hash: StableText
    source_snapshot_hash: StableText
    source_file_count: int = Field(ge=0)
    package_versions: tuple[tuple[StableText, StableText], ...] = Field(default_factory=tuple)
    python_version: StableText
    os_name: StableText
    platform: StableText
    machine: StableText
    processor: StableText
    gpu_metadata: tuple[tuple[StableText, StableText], ...] = Field(default_factory=tuple)
    backend_kind: StableText
    endpoint_type: StableText
    configured_model: StableText | None = None
    reported_model: StableText | None = None
    prompt_hashes: tuple[tuple[StableText, StableText], ...] = Field(default_factory=tuple)
    verifier_fairness: JsonObject = Field(default_factory=dict)
    started_at: datetime
    ended_at: datetime
    wall_clock_ms: int = Field(ge=0)
    runtime_trajectory: JsonObject
    oracle_input: JsonObject
    oracle_result: JsonObject
    initial_state_hash: StableText
    final_state_hash: StableText
    record_checksum: StableText | None = None

    @field_validator("started_at", "ended_at")
    @classmethod
    def _normalize_time(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("package_versions", "gpu_metadata", "prompt_hashes")
    @classmethod
    def _canonicalize_pairs(
        cls, value: tuple[tuple[str, str], ...]
    ) -> tuple[tuple[str, str], ...]:
        return tuple(sorted(dict(value).items(), key=lambda item: item[0]))

    def with_checksum(self) -> RawTrajectoryRecord:
        """Return a copy with a checksum over all fields except the checksum field."""
        return self.model_copy(update={"record_checksum": checksum_for_record(self)})

    def checksum_valid(self) -> bool:
        """Return true when the stored checksum matches the record payload."""
        return (
            self.record_checksum is not None
            and self.record_checksum == checksum_for_record(self)
        )


class RunManifest(BaseModel):
    """Manifest stored at the root of one run directory."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: int = RUN_MANIFEST_SCHEMA_VERSION
    run_id: StableText
    suite_id: StableText
    suite_kind: StableText
    status: RunManifestStatus
    created_at: datetime
    updated_at: datetime
    config_hash: StableText
    source_snapshot_hash: StableText
    source_file_count: int = Field(ge=0)
    expected_trajectories: int = Field(ge=0)
    completed_trajectories: int = Field(ge=0)
    skipped_trajectories: int = Field(default=0, ge=0)
    conditions: tuple[TrajectoryCondition, ...] = Field(default_factory=tuple)

    @field_validator("created_at", "updated_at")
    @classmethod
    def _normalize_time(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @field_validator("conditions")
    @classmethod
    def _canonicalize_conditions(
        cls, value: tuple[TrajectoryCondition, ...]
    ) -> tuple[TrajectoryCondition, ...]:
        return tuple(sorted(value, key=lambda condition: condition.execution_index))


class ResultVerificationReport(BaseModel):
    """Verification report for a raw run directory."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    valid: bool
    run_id: StableText
    suite_id: StableText | None = None
    expected_trajectories: int = Field(ge=0)
    completed_files: int = Field(ge=0)
    partial_files: int = Field(ge=0)
    corrupt_files: tuple[StableText, ...] = Field(default_factory=tuple)
    checksum_failures: tuple[StableText, ...] = Field(default_factory=tuple)
    duplicate_trajectory_ids: tuple[StableText, ...] = Field(default_factory=tuple)
    missing_trajectory_ids: tuple[StableText, ...] = Field(default_factory=tuple)
    canonical_outcome_failures: tuple[StableText, ...] = Field(default_factory=tuple)
    warnings: tuple[StableText, ...] = Field(default_factory=tuple)
    records_by_defense: tuple[tuple[StableText, int], ...] = Field(default_factory=tuple)
    full_verifier_calls_by_defense: tuple[tuple[StableText, int], ...] = Field(
        default_factory=tuple
    )

    @field_validator(
        "corrupt_files",
        "checksum_failures",
        "duplicate_trajectory_ids",
        "missing_trajectory_ids",
        "canonical_outcome_failures",
        "warnings",
    )
    @classmethod
    def _canonicalize_text(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(dict.fromkeys(value)))

    @field_validator("records_by_defense", "full_verifier_calls_by_defense")
    @classmethod
    def _canonicalize_counts(
        cls, value: tuple[tuple[str, int], ...]
    ) -> tuple[tuple[str, int], ...]:
        return tuple(sorted(value, key=lambda item: item[0]))


class ExperimentRunSummary(BaseModel):
    """CLI-facing summary for run and resume commands."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: StableText
    run_dir: StableText
    suite_id: StableText
    expected_trajectories: int = Field(ge=0)
    completed_trajectories: int = Field(ge=0)
    skipped_trajectories: int = Field(ge=0)
    failed_trajectories: int = Field(ge=0)
    status: RunManifestStatus
    verification: ResultVerificationReport | None = None


def checksum_for_record(record: RawTrajectoryRecord) -> str:
    """Return a stable SHA-256 checksum for one raw record."""
    payload = record.model_dump(mode="json", exclude={"record_checksum"})
    return stable_json_sha256(payload)


def stable_json_sha256(payload: dict[str, Any]) -> str:
    """Return SHA-256 over compact sorted JSON without fabricating missing fields."""
    data = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def write_json_atomic(path: Path, payload: dict[str, Any], *, overwrite: bool) -> None:
    """Write JSON with a temporary file and optional overwrite guard."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        msg = f"refusing to overwrite existing result file: {path}"
        raise FileExistsError(msg)
    temp = path.with_name(f"{path.name}.partial")
    text = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
        allow_nan=False,
    )
    temp.write_text(text + "\n", encoding="utf-8")
    if path.exists() and not overwrite:
        msg = f"refusing to overwrite existing result file: {path}"
        raise FileExistsError(msg)
    temp.replace(path)


def write_manifest(path: Path, manifest: RunManifest) -> None:
    """Write or replace a run manifest."""
    write_json_atomic(path, manifest.model_dump(mode="json"), overwrite=True)


def write_raw_record(path: Path, record: RawTrajectoryRecord) -> None:
    """Write one raw trajectory record without overwriting an existing completed file."""
    checked = record.with_checksum()
    write_json_atomic(path, checked.model_dump(mode="json"), overwrite=False)


def read_raw_record(path: Path) -> RawTrajectoryRecord:
    """Read and validate one raw trajectory record."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        msg = f"raw trajectory record must be a JSON object: {path}"
        raise ValueError(msg)
    return RawTrajectoryRecord.model_validate(data)


def read_manifest(path: Path) -> RunManifest:
    """Read one run manifest."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        msg = f"run manifest must be a JSON object: {path}"
        raise ValueError(msg)
    return RunManifest.model_validate(data)
