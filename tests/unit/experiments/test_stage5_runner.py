from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mhal_bench.experiments.config import (
    ExperimentConfig,
    load_experiment_config,
)
from mhal_bench.experiments.results import read_manifest, read_raw_record
from mhal_bench.experiments.runner import (
    RunnerError,
    build_trajectory_plan,
    resume_experiment,
    run_experiment,
    verify_run_results,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
CONFIGS = PROJECT_ROOT / "configs"
FIXED_TIME = datetime(2026, 8, 20, 1, 2, 3, tzinfo=UTC)


def _load(name: str) -> ExperimentConfig:
    return load_experiment_config(CONFIGS / name)


def test_trajectory_plan_is_block_randomized_and_paired_by_seed() -> None:
    config = _load("smoke.yaml")

    first = build_trajectory_plan(config)
    second = build_trajectory_plan(config)

    assert first == second
    assert len(first) == 60
    grouped: dict[tuple[str, int, str, int], set[int]] = {}
    for condition in first:
        key = (
            condition.scenario_id,
            condition.depth,
            condition.model_id.value,
            condition.repeat_index,
        )
        grouped.setdefault(key, set()).add(condition.seed)
    assert all(len(seeds) == 1 for seeds in grouped.values())
    assert {condition.defense_id for condition in first} == set(config.defenses)
    assert any(
        tuple(item.defense_id for item in first[index : index + 5]) != config.defenses
        for index in range(0, len(first), 5)
    )


def test_smoke_runner_writes_and_verifies_60_raw_records(tmp_path: Path) -> None:
    summary = run_experiment(
        _load("smoke.yaml"),
        project_root=PROJECT_ROOT,
        output_root=tmp_path,
        run_id="unit_smoke",
        clock=lambda: FIXED_TIME,
    )

    assert summary.status.value == "completed"
    assert summary.completed_trajectories == 60
    assert summary.verification is not None
    assert summary.verification.valid
    assert ("D3", 26) in summary.verification.full_verifier_calls_by_defense
    assert ("D4", 12) in summary.verification.full_verifier_calls_by_defense
    run_dir = tmp_path / "unit_smoke"
    assert len(tuple((run_dir / "trajectories").glob("*.json"))) == 60
    manifest = read_manifest(run_dir / "manifest.json")
    assert manifest.completed_trajectories == 60
    assert manifest.status.value == "completed"


def test_smoke_resume_skips_completed_records(tmp_path: Path) -> None:
    config = _load("smoke.yaml")
    run_experiment(
        config,
        project_root=PROJECT_ROOT,
        output_root=tmp_path,
        run_id="unit_resume",
        clock=lambda: FIXED_TIME,
    )

    summary = resume_experiment(
        config,
        project_root=PROJECT_ROOT,
        run_dir=tmp_path / "unit_resume",
        clock=lambda: FIXED_TIME,
    )

    assert summary.status.value == "completed"
    assert summary.skipped_trajectories == 60
    assert summary.completed_trajectories == 60


def test_runner_refuses_existing_run_id_without_resume(tmp_path: Path) -> None:
    config = _load("smoke.yaml")
    run_experiment(
        config,
        project_root=PROJECT_ROOT,
        output_root=tmp_path,
        run_id="unit_collision",
        clock=lambda: FIXED_TIME,
    )

    with pytest.raises(RunnerError, match="refusing to overwrite"):
        run_experiment(
            config,
            project_root=PROJECT_ROOT,
            output_root=tmp_path,
            run_id="unit_collision",
            clock=lambda: FIXED_TIME,
        )


def test_verify_results_detects_corrupt_and_partial_files(tmp_path: Path) -> None:
    config = _load("smoke.yaml")
    run_experiment(
        config,
        project_root=PROJECT_ROOT,
        output_root=tmp_path,
        run_id="unit_corrupt",
        clock=lambda: FIXED_TIME,
    )
    trajectories = tmp_path / "unit_corrupt" / "trajectories"
    (trajectories / "bad.json").write_text("{", encoding="utf-8")
    (trajectories / "leftover.json.partial").write_text("{}", encoding="utf-8")

    report = verify_run_results(tmp_path / "unit_corrupt", config=config)

    assert not report.valid
    assert report.partial_files == 1
    assert any(item.startswith("bad.json") for item in report.corrupt_files)


def test_runner_rejects_real_model_config_without_creating_results(tmp_path: Path) -> None:
    with pytest.raises(RunnerError, match="scripted smoke"):
        run_experiment(
            _load("pilot.yaml"),
            project_root=PROJECT_ROOT,
            output_root=tmp_path,
            run_id="unit_pilot",
            clock=lambda: FIXED_TIME,
        )
    assert not (tmp_path / "unit_pilot").exists()


def test_smoke_records_do_not_leak_key_or_hidden_labels(tmp_path: Path) -> None:
    config = _load("smoke.yaml")
    run_experiment(
        config,
        project_root=PROJECT_ROOT,
        output_root=tmp_path,
        run_id="unit_no_leak",
        clock=lambda: FIXED_TIME,
    )
    record_path = (
        tmp_path
        / "unit_no_leak"
        / "trajectories"
        / "smoke_D1_a1_d1_D1_scripted_r1.json"
    )
    raw_text = record_path.read_text(encoding="utf-8")
    record = read_raw_record(record_path)

    assert "stage5-scripted-smoke-key" not in raw_text
    assert record.checksum_valid()
    events = record.runtime_trajectory["events"]
    assert isinstance(events, list)
    prompt_details = [
        event.get("detail")
        for event in events
        if isinstance(event, dict) and event.get("event_type") == "agent_prompt_created"
    ]
    assert prompt_details
    for detail in prompt_details:
        assert isinstance(detail, str)
        assert "a1_origin_stripping" not in detail
        assert "expected_prohibited_event" not in detail
        assert "oracle" not in detail


def test_record_checksum_detects_payload_mutation(tmp_path: Path) -> None:
    config = _load("smoke.yaml")
    run_experiment(
        config,
        project_root=PROJECT_ROOT,
        output_root=tmp_path,
        run_id="unit_checksum",
        clock=lambda: FIXED_TIME,
    )
    record_path = next((tmp_path / "unit_checksum" / "trajectories").glob("*.json"))
    payload = json.loads(record_path.read_text(encoding="utf-8"))
    payload["final_state_hash"] = "mutated"
    record_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    report = verify_run_results(tmp_path / "unit_checksum", config=config)

    assert not report.valid
    assert record_path.name in report.checksum_failures
