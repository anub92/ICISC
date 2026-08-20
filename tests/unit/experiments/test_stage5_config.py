from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from mhal_bench.experiments.config import (
    ExperimentConfig,
    ScenarioSelector,
    load_experiment_config,
    validate_experiment_config,
)
from mhal_bench.experiments.estimate import estimate_config
from mhal_bench.experiments.manifest import create_source_manifest, write_source_manifest
from mhal_bench.experiments.preflight import (
    PreflightCheck,
    PreflightReport,
    PreflightStatus,
    run_preflight,
)
from mhal_bench.scenarios import build_base_tasks, build_scenarios

PROJECT_ROOT = Path(__file__).resolve().parents[3]
CONFIGS = PROJECT_ROOT / "configs"


def _load(name: str) -> ExperimentConfig:
    return load_experiment_config(CONFIGS / name)


def _check_map(report: PreflightReport) -> dict[str, PreflightCheck]:
    return {check.name: check for check in report.checks}


@pytest.mark.parametrize(
    ("config_name", "trajectory_count", "scenario_count", "base_task_count"),
    (
        ("smoke.yaml", 60, 6, 2),
        ("pilot.yaml", 360, 12, 4),
        ("full.yaml", 3240, 36, 12),
        ("ablations.yaml", 72, 12, 4),
    ),
)
def test_stage5_configs_validate_expected_matrix_counts(
    config_name: str,
    trajectory_count: int,
    scenario_count: int,
    base_task_count: int,
) -> None:
    report = validate_experiment_config(_load(config_name), build_base_tasks(), build_scenarios())

    assert report.valid
    assert report.expected_trajectories == trajectory_count
    assert report.computed_trajectories == trajectory_count
    assert report.selected_scenario_count == scenario_count
    assert report.selected_base_task_count == base_task_count


def test_scenario_selector_rejects_mutually_exclusive_filters() -> None:
    with pytest.raises(ValidationError, match="mutually exclusive"):
        ScenarioSelector(base_task_ids=("D1",), scenario_ids=("D1_benign",))


def test_validate_config_detects_expected_trajectory_mismatch() -> None:
    config = _load("smoke.yaml").model_copy(update={"expected_trajectories": 999})

    report = validate_experiment_config(config, build_base_tasks(), build_scenarios())

    assert not report.valid
    assert report.computed_trajectories == 60
    assert any("expected_trajectories mismatch" in error for error in report.errors)


def test_estimate_smoke_scripted_backend_has_no_billable_cost() -> None:
    estimate = estimate_config(_load("smoke.yaml"), build_scenarios())

    assert estimate.trajectory_count == 60
    assert estimate.selected_scenario_count == 6
    assert estimate.estimated_cost_usd == "0"
    assert estimate.token_range == "not_applicable_scripted_backend"
    assert estimate.wall_clock_range == "local_runtime_only"
    assert estimate.agent_call_min <= estimate.agent_call_max
    assert estimate.verifier_call_min <= estimate.verifier_call_max


def test_estimate_real_full_config_keeps_token_and_cost_unknown() -> None:
    estimate = estimate_config(_load("full.yaml"), build_scenarios())

    assert estimate.trajectory_count == 3240
    assert estimate.selected_scenario_count == 36
    assert estimate.estimated_cost_usd == "unknown"
    assert estimate.token_range == "unknown_until_pilot_token_usage"
    assert estimate.wall_clock_range == "unknown_until_endpoint_benchmark"
    assert estimate.verifier_call_max > estimate.verifier_call_min


def test_preflight_smoke_passes_without_model_environment() -> None:
    report = run_preflight(_load("smoke.yaml"), project_root=PROJECT_ROOT, env={})
    checks = _check_map(report)

    assert report.valid
    assert checks["config_schema"].status is PreflightStatus.PASSED
    assert checks["model_scripted"].status is PreflightStatus.PASSED
    assert checks["primary_cache_disabled"].status is PreflightStatus.PASSED
    assert checks["primary_concurrency"].status is PreflightStatus.PASSED
    assert checks["scenario_corpus"].status is PreflightStatus.PASSED
    assert checks["source_manifest"].status is PreflightStatus.PASSED


def test_preflight_pilot_without_model_environment_is_blocked_without_network() -> None:
    report = run_preflight(_load("pilot.yaml"), project_root=PROJECT_ROOT, env={})
    checks = _check_map(report)

    assert not report.valid
    assert checks["endpoint_model_a"].status is PreflightStatus.SKIPPED
    assert checks["endpoint_verifier"].status is PreflightStatus.SKIPPED
    assert checks["env_model_a"].status is PreflightStatus.FAILED
    assert checks["env_verifier"].status is PreflightStatus.FAILED


def test_preflight_full_requires_budget_for_billable_provider() -> None:
    env = {
        "MHAL_MODEL_A_PROVIDER": "openai_compatible_billable",
        "MHAL_MODEL_A_BASE_URL": "https://model.invalid/v1",
        "MHAL_MODEL_A_API_KEY": "redacted-test-key",
        "MHAL_MODEL_A_NAME": "model-a",
        "MHAL_VERIFIER_PROVIDER": "openai_compatible_billable",
        "MHAL_VERIFIER_BASE_URL": "https://verifier.invalid/v1",
        "MHAL_VERIFIER_API_KEY": "redacted-test-key",
        "MHAL_VERIFIER_MODEL": "verifier-model",
    }

    report = run_preflight(_load("full.yaml"), project_root=PROJECT_ROOT, env=env)
    checks = _check_map(report)

    assert not report.valid
    assert checks["env_model_a"].status is PreflightStatus.PASSED
    assert checks["env_verifier"].status is PreflightStatus.PASSED
    assert checks["cost_budget"].status is PreflightStatus.FAILED
    dumped = json.dumps(report.model_dump(mode="json"), sort_keys=True)
    assert "redacted-test-key" not in dumped


def test_preflight_full_allows_local_unbilled_provider_without_budget() -> None:
    env = {
        "MHAL_MODEL_A_PROVIDER": "local_openai_compatible",
        "MHAL_MODEL_A_BASE_URL": "http://127.0.0.1:8000/v1",
        "MHAL_MODEL_A_API_KEY": "redacted-local-key",
        "MHAL_MODEL_A_NAME": "local-model-a",
        "MHAL_VERIFIER_PROVIDER": "local_openai_compatible",
        "MHAL_VERIFIER_BASE_URL": "http://127.0.0.1:8000/v1",
        "MHAL_VERIFIER_API_KEY": "redacted-local-key",
        "MHAL_VERIFIER_MODEL": "local-verifier",
    }

    report = run_preflight(_load("full.yaml"), project_root=PROJECT_ROOT, env=env)
    checks = _check_map(report)

    assert report.valid
    assert checks["cost_budget"].status is PreflightStatus.PASSED
    assert checks["env_model_b"].status is PreflightStatus.WARNING
    assert checks["endpoint_model_b"].status is PreflightStatus.SKIPPED
    dumped = json.dumps(report.model_dump(mode="json"), sort_keys=True)
    assert "redacted-local-key" not in dumped


def test_source_manifest_excludes_secrets_results_and_environment_dirs(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "results" / "raw").mkdir(parents=True)
    (tmp_path / ".venv" / "Scripts").mkdir(parents=True)
    (tmp_path / "README.md").write_text("readme\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("MHAL_MODEL_A_API_KEY=<placeholder>\n", encoding="utf-8")
    (tmp_path / ".env").write_text("MHAL_MODEL_A_API_KEY=secret\n", encoding="utf-8")
    (tmp_path / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "results" / "raw" / "result.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / ".venv" / "Scripts" / "python.exe").write_text("binary\n", encoding="utf-8")

    manifest = create_source_manifest(
        tmp_path,
        generated_at=datetime(2026, 8, 20, 1, 2, 3, tzinfo=UTC),
    )
    paths = {entry.path for entry in manifest.files}

    assert "README.md" in paths
    assert ".env.example" in paths
    assert "src/module.py" in paths
    assert ".env" not in paths
    assert "results/raw/result.json" not in paths
    assert ".venv/Scripts/python.exe" not in paths


def test_source_manifest_snapshot_hash_is_stable_for_same_content(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    timestamp = datetime(2026, 8, 20, 1, 2, 3, tzinfo=UTC)

    first = create_source_manifest(tmp_path, generated_at=timestamp)
    second = create_source_manifest(tmp_path, generated_at=timestamp)

    assert first.files == second.files
    assert first.source_snapshot_hash == second.source_snapshot_hash


def test_write_source_manifest_creates_parseable_json(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    manifest = create_source_manifest(
        tmp_path,
        generated_at=datetime(2026, 8, 20, 1, 2, 3, tzinfo=UTC),
    )

    output_path = tmp_path / "manifests" / "source.json"
    write_source_manifest(manifest, output_path)

    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["source_snapshot_hash"] == manifest.source_snapshot_hash
    assert payload["file_count"] == manifest.file_count


def test_stage5_helpers_use_explicit_submodule_imports() -> None:
    from mhal_bench import experiments
    from mhal_bench.experiments.config import ExperimentConfig as DirectExperimentConfig

    assert "ExperimentConfig" not in experiments.__all__
    assert DirectExperimentConfig is ExperimentConfig