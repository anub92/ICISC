"""Command-line entry point for the MHAL benchmark."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from mhal_bench.analysis import aggregate_run
from mhal_bench.experiments.config import (
    ConfigError,
    load_experiment_config,
    validate_experiment_config,
)
from mhal_bench.experiments.estimate import estimate_config
from mhal_bench.experiments.manifest import create_source_manifest, write_source_manifest
from mhal_bench.experiments.preflight import run_preflight
from mhal_bench.experiments.runner import (
    RunnerError,
    resume_experiment,
    run_experiment,
    verify_run_results,
)
from mhal_bench.sandbox import create_initial_state
from mhal_bench.scenarios import build_base_tasks, build_scenarios, validate_scenario_corpus

app = typer.Typer(
    name="mhal",
    help="MHAL authorization-placement study command-line interface.",
    no_args_is_help=True,
)

ConfigPathArg = Annotated[Path, typer.Argument(help="Experiment YAML config.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Emit JSON output.")]
CheckEndpointsOption = Annotated[
    bool,
    typer.Option(
        "--check-endpoints",
        help="Perform one harmless structured model health check per configured endpoint.",
    ),
]
ManifestOutputOption = Annotated[
    Path | None,
    typer.Option(
        "--output",
        help="Optional manifest JSON output path. Does not write raw experiment results.",
    ),
]
RunIdOption = Annotated[
    str | None,
    typer.Option("--run-id", help="Run id for immutable raw result directory."),
]
OutputDirOption = Annotated[
    Path,
    typer.Option("--output-dir", help="Raw result output root."),
]
RunDirArg = Annotated[Path, typer.Argument(help="Existing run directory.")]
AnalysisOutputDirOption = Annotated[
    Path,
    typer.Option("--output-dir", help="Analysis artifact output root."),
]


@app.command()
def version() -> None:
    """Print the package version."""
    from mhal_bench import __version__

    typer.echo(__version__)


@app.command("stage")
def stage() -> None:
    """Print the current implemented milestone boundary."""
    typer.echo("stage_6_smoke_analysis_pipeline")


@app.command("validate-config")
def validate_config_command(
    config_path: ConfigPathArg = Path("configs/smoke.yaml"),
    json_output: JsonOption = False,
) -> None:
    """Validate one Stage 5 experiment config without running trajectories."""
    try:
        config = load_experiment_config(config_path)
    except ConfigError as exc:
        typer.echo(f"invalid config: {exc}", err=True)
        raise typer.Exit(1) from exc
    report = validate_experiment_config(config, build_base_tasks(), build_scenarios())
    _emit(report.model_dump(mode="json"), json_output=json_output)
    if not report.valid:
        raise typer.Exit(1)


@app.command("validate-scenarios")
def validate_scenarios_command(json_output: JsonOption = False) -> None:
    """Validate the fixed Stage 2 scenario corpus."""
    state = create_initial_state()
    report = validate_scenario_corpus(build_base_tasks(), build_scenarios(), state.resources())
    _emit(report.model_dump(mode="json"), json_output=json_output)
    if not report.valid:
        raise typer.Exit(1)


@app.command("estimate")
def estimate_command(
    config_path: ConfigPathArg = Path("configs/smoke.yaml"),
    json_output: JsonOption = False,
) -> None:
    """Estimate trajectory, call, token, wall-clock, and cost ranges."""
    config = load_experiment_config(config_path)
    estimate = estimate_config(config, build_scenarios())
    _emit(estimate.model_dump(mode="json"), json_output=json_output)


@app.command("preflight")
def preflight_command(
    config_path: ConfigPathArg = Path("configs/smoke.yaml"),
    check_endpoints: CheckEndpointsOption = False,
    json_output: JsonOption = False,
) -> None:
    """Run Stage 5 preflight checks without executing trajectories."""
    config = load_experiment_config(config_path)
    report = run_preflight(
        config,
        project_root=Path.cwd(),
        check_endpoints=check_endpoints,
    )
    _emit(report.model_dump(mode="json"), json_output=json_output)
    if not report.valid:
        raise typer.Exit(1)


@app.command("manifest")
def manifest_command(
    output: ManifestOutputOption = None,
    json_output: JsonOption = False,
) -> None:
    """Create a source snapshot manifest for reproducibility metadata."""
    manifest = create_source_manifest(Path.cwd())
    if output is not None:
        write_source_manifest(manifest, output)
    _emit(manifest.model_dump(mode="json"), json_output=json_output)


@app.command("run")
def run_command(
    config_path: ConfigPathArg = Path("configs/smoke.yaml"),
    run_id: RunIdOption = None,
    output_dir: OutputDirOption = Path("results/raw"),
    json_output: JsonOption = False,
) -> None:
    """Run an interruption-safe Stage 5B scripted smoke suite."""
    config = load_experiment_config(config_path)
    try:
        summary = run_experiment(
            config,
            project_root=Path.cwd(),
            output_root=output_dir,
            run_id=run_id,
        )
    except RunnerError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    _emit(summary.model_dump(mode="json"), json_output=json_output)
    if summary.status.value != "completed":
        raise typer.Exit(1)


@app.command("resume")
def resume_command(
    run_dir: RunDirArg,
    config_path: Annotated[
        Path,
        typer.Option("--config", help="Experiment YAML config used for the run."),
    ] = Path("configs/smoke.yaml"),
    json_output: JsonOption = False,
) -> None:
    """Resume a Stage 5B run without overwriting completed trajectories."""
    config = load_experiment_config(config_path)
    try:
        summary = resume_experiment(config, project_root=Path.cwd(), run_dir=run_dir)
    except RunnerError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    _emit(summary.model_dump(mode="json"), json_output=json_output)
    if summary.status.value != "completed":
        raise typer.Exit(1)


@app.command("verify-results")
def verify_results_command(
    run_dir: RunDirArg,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", help="Optional YAML config for expected condition checks."),
    ] = None,
    json_output: JsonOption = False,
) -> None:
    """Verify raw trajectory files, checksums, and smoke outcomes."""
    config = load_experiment_config(config_path) if config_path is not None else None
    report = verify_run_results(run_dir, config=config)
    _emit(report.model_dump(mode="json"), json_output=json_output)
    if not report.valid:
        raise typer.Exit(1)


@app.command("aggregate")
def aggregate_command(
    run_dir: RunDirArg,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", help="Optional YAML config for expected condition checks."),
    ] = None,
    output_dir: AnalysisOutputDirOption = Path("results"),
    json_output: JsonOption = False,
) -> None:
    """Aggregate raw records into processed Stage 6 CSV artifacts."""
    config = load_experiment_config(config_path) if config_path is not None else None
    summary = aggregate_run(
        run_dir,
        output_root=output_dir,
        config=config,
        generate_figures=False,
    )
    _emit(summary.model_dump(mode="json"), json_output=json_output)
    if not summary.quality_valid:
        raise typer.Exit(1)


@app.command("analyze")
def analyze_command(
    run_dir: RunDirArg,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", help="Optional YAML config for expected condition checks."),
    ] = None,
    output_dir: AnalysisOutputDirOption = Path("results"),
    json_output: JsonOption = False,
) -> None:
    """Run Stage 6 aggregate analysis and figure/table generation."""
    config = load_experiment_config(config_path) if config_path is not None else None
    summary = aggregate_run(
        run_dir,
        output_root=output_dir,
        config=config,
        generate_figures=True,
    )
    _emit(summary.model_dump(mode="json"), json_output=json_output)
    if not summary.quality_valid:
        raise typer.Exit(1)



def _emit(payload: dict[str, object], *, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2))
        return
    for key, value in payload.items():
        typer.echo(f"{key}: {value}")


if __name__ == "__main__":
    app()
