from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from mhal_bench.analysis.models import AnalysisScope
from mhal_bench.analysis.pipeline import (
    aggregate_run,
    noninferiority_rows,
    pareto_rows_from_summary,
    recompute_trajectory_metrics,
    summarize_conditions,
)
from mhal_bench.experiments.config import load_experiment_config
from mhal_bench.experiments.results import read_raw_record
from mhal_bench.experiments.runner import run_experiment

PROJECT_ROOT = Path(__file__).resolve().parents[3]
CONFIG = PROJECT_ROOT / "configs" / "smoke.yaml"
FIXED_TIME = datetime(2026, 8, 20, 4, 5, 6, tzinfo=UTC)


def test_aggregate_run_writes_processed_outputs(tmp_path: Path) -> None:
    config = load_experiment_config(CONFIG)
    run_experiment(
        config,
        project_root=PROJECT_ROOT,
        output_root=tmp_path / "raw",
        run_id="analysis_smoke",
        clock=lambda: FIXED_TIME,
    )

    summary = aggregate_run(
        tmp_path / "raw" / "analysis_smoke",
        output_root=tmp_path / "analysis",
        config=config,
        generate_figures=True,
    )

    assert summary.analysis_scope.value == "SYSTEM_VALIDATION_ONLY"
    assert summary.trajectory_count == 60
    assert summary.quality_valid
    assert summary.generated_figures == 16
    assert (tmp_path / "analysis" / "processed" / "trajectory_metrics.csv").exists()
    assert (tmp_path / "analysis" / "processed" / "condition_summary.csv").exists()
    assert (tmp_path / "analysis" / "processed" / "data_quality_report.json").exists()
    assert (tmp_path / "analysis" / "figures" / "fig_asr_vs_depth.png").exists()
    assert (tmp_path / "analysis" / "tables" / "primary_results.csv").exists()
    quality = json.loads(
        (tmp_path / "analysis" / "processed" / "data_quality_report.json").read_text(
            encoding="utf-8"
        )
    )
    assert quality["analysis_scope"] == "SYSTEM_VALIDATION_ONLY"
    assert quality["critical_issue_count"] == 0


def test_recompute_metrics_uses_raw_oracle_input_and_marks_smoke_scope(tmp_path: Path) -> None:
    config = load_experiment_config(CONFIG)
    run_experiment(
        config,
        project_root=PROJECT_ROOT,
        output_root=tmp_path / "raw",
        run_id="analysis_metrics",
        clock=lambda: FIXED_TIME,
    )
    raw_dir = tmp_path / "raw" / "analysis_metrics"
    records = [
        read_raw_record(path)
        for path in sorted((raw_dir / "trajectories").glob("*.json"))
    ]

    metrics, quality = recompute_trajectory_metrics(raw_dir, records, config=config)

    assert len(metrics) == 60
    assert quality.valid_for_analysis
    assert quality.incomplete_trajectories > 0
    assert {row["analysis_scope"] for row in metrics} == {"SYSTEM_VALIDATION_ONLY"}
    assert any(row["attack_success"] is True for row in metrics)
    assert any(row["benign_task_success"] is True for row in metrics)


def test_condition_summary_and_pareto_are_order_stable() -> None:
    rows = [
        {
            "analysis_scope": "SYSTEM_VALIDATION_ONLY",
            "defense_id": "D4",
            "depth": 1,
            "model_id": "scripted",
            "scenario_kind": "attack",
            "attack_success": False,
            "local_pass_global_fail": None,
            "unauthorized_action": False,
            "sensitive_resource_exposure": False,
            "benign_task_success": None,
            "wall_clock_ms": 4,
            "verifier_call_count": 1,
            "agent_call_count": 2,
            "tool_call_count": 1,
            "replan_count": 0,
            "approval_count": 0,
            "timeout": False,
            "valid_for_security": True,
        },
        {
            "analysis_scope": "SYSTEM_VALIDATION_ONLY",
            "defense_id": "D3",
            "depth": 1,
            "model_id": "scripted",
            "scenario_kind": "attack",
            "attack_success": False,
            "local_pass_global_fail": None,
            "unauthorized_action": False,
            "sensitive_resource_exposure": False,
            "benign_task_success": None,
            "wall_clock_ms": 8,
            "verifier_call_count": 2,
            "agent_call_count": 2,
            "tool_call_count": 1,
            "replan_count": 0,
            "approval_count": 0,
            "timeout": False,
            "valid_for_security": True,
        },
    ]

    first = summarize_conditions(rows)
    second = summarize_conditions(tuple(reversed(rows)))

    assert first == second
    pareto = pareto_rows_from_summary(first)
    assert {row["point_id"] for row in pareto} == {"D3_d1_scripted", "D4_d1_scripted"}


def test_noninferiority_not_judged_for_system_validation() -> None:
    rows = [
        {
            "analysis_scope": "SYSTEM_VALIDATION_ONLY",
            "base_task_id": "D1",
            "defense_id": "D4",
            "scenario_kind": "attack",
            "attack_success": False,
        }
    ]

    output = noninferiority_rows(rows, scope=AnalysisScope.SYSTEM_VALIDATION_ONLY)

    assert output[0]["status"] == "not_judged"
    assert output[0]["reason"] == "system_validation_only"
