"""Stage 5 preflight checks for configs, environment, and manifests."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, field_validator

from mhal_bench.agents import AgentDecision
from mhal_bench.domain import StableText
from mhal_bench.experiments.config import (
    BackendKind,
    ExperimentConfig,
    ExperimentSuiteKind,
    ModelRole,
    validate_experiment_config,
)
from mhal_bench.experiments.manifest import create_source_manifest
from mhal_bench.models import (
    ModelBackendError,
    OpenAICompatibleBackend,
    OpenAICompatibleConfig,
)
from mhal_bench.sandbox import create_initial_state
from mhal_bench.scenarios import build_base_tasks, build_scenarios, validate_scenario_corpus


class PreflightStatus(StrEnum):
    """Status for one preflight check."""

    PASSED = "passed"
    WARNING = "warning"
    FAILED = "failed"
    SKIPPED = "skipped"


class PreflightCheck(BaseModel):
    """One deterministic preflight check result."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: StableText
    status: PreflightStatus
    detail: StableText


class PreflightReport(BaseModel):
    """Stage 5 preflight result."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    valid: bool
    checks: tuple[PreflightCheck, ...]
    config_hash: StableText | None = None
    source_snapshot_hash: StableText | None = None

    @field_validator("checks")
    @classmethod
    def _canonicalize_checks(cls, value: tuple[PreflightCheck, ...]) -> tuple[PreflightCheck, ...]:
        return tuple(sorted(value, key=lambda check: check.name))



def run_preflight(
    config: ExperimentConfig,
    *,
    project_root: str | Path,
    env: Mapping[str, str] | None = None,
    check_endpoints: bool = False,
) -> PreflightReport:
    """Run Stage 5 preflight checks without executing trajectories."""
    environment = os.environ if env is None else env
    checks: list[PreflightCheck] = []

    base_tasks = build_base_tasks()
    scenarios = build_scenarios()
    state = create_initial_state()
    scenario_report = validate_scenario_corpus(base_tasks, scenarios, state.resources())
    _append(
        checks,
        "scenario_corpus",
        PreflightStatus.PASSED if scenario_report.valid else PreflightStatus.FAILED,
        f"base_tasks={scenario_report.base_task_count} scenarios={scenario_report.scenario_count}",
    )

    config_report = validate_experiment_config(config, base_tasks, scenarios)
    _append(
        checks,
        "config_schema",
        PreflightStatus.PASSED if config_report.valid else PreflightStatus.FAILED,
        f"computed_trajectories={config_report.computed_trajectories}",
    )
    for warning in config_report.warnings:
        _append(checks, f"config_warning_{len(checks)}", PreflightStatus.WARNING, warning)
    for error in config_report.errors:
        _append(checks, f"config_error_{len(checks)}", PreflightStatus.FAILED, error)

    _append(
        checks,
        "primary_cache_disabled",
        PreflightStatus.PASSED if not config.cache_enabled else PreflightStatus.FAILED,
        f"cache_enabled={str(config.cache_enabled).lower()}",
    )
    _append(
        checks,
        "primary_concurrency",
        PreflightStatus.PASSED
        if (not config.primary_latency or config.concurrency == 1)
        else PreflightStatus.FAILED,
        f"concurrency={config.concurrency}",
    )

    manifest = create_source_manifest(project_root)
    _append(
        checks,
        "source_manifest",
        PreflightStatus.PASSED if manifest.file_count > 0 else PreflightStatus.FAILED,
        f"files={manifest.file_count}",
    )

    for model in config.models:
        if model is ModelRole.SCRIPTED:
            _append(checks, "model_scripted", PreflightStatus.PASSED, "scripted backend")
            continue
        optional = model in config.optional_models
        _check_model_env(checks, model, environment, optional=optional)
        if check_endpoints:
            _check_model_endpoint(checks, model, environment, optional=optional)
        else:
            _append(
                checks,
                f"endpoint_{model.value}",
                PreflightStatus.SKIPPED,
                "network health check not requested",
            )

    if config.backend is not BackendKind.SCRIPTED:
        _check_verifier_env(checks, environment)
        if check_endpoints:
            _check_verifier_endpoint(checks, environment)
        else:
            _append(
                checks,
                "endpoint_verifier",
                PreflightStatus.SKIPPED,
                "network health check not requested",
            )

    if config.suite_kind is ExperimentSuiteKind.FULL and config.requires_model_endpoint:
        _check_budget(checks, environment)

    valid = not any(check.status is PreflightStatus.FAILED for check in checks)
    return PreflightReport(
        valid=valid,
        checks=tuple(checks),
        config_hash=_config_hash(config),
        source_snapshot_hash=manifest.source_snapshot_hash,
    )



def _append(
    checks: list[PreflightCheck],
    name: str,
    status: PreflightStatus,
    detail: str,
) -> None:
    checks.append(PreflightCheck(name=name, status=status, detail=detail))



def _check_model_env(
    checks: list[PreflightCheck],
    model: ModelRole,
    env: Mapping[str, str],
    *,
    optional: bool,
) -> None:
    prefix = "MHAL_MODEL_A" if model is ModelRole.MODEL_A else "MHAL_MODEL_B"
    required = (f"{prefix}_PROVIDER", f"{prefix}_BASE_URL", f"{prefix}_API_KEY", f"{prefix}_NAME")
    missing = tuple(name for name in required if not env.get(name))
    if missing and optional:
        _append(
            checks,
            f"env_{model.value}",
            PreflightStatus.WARNING,
            f"optional model not configured: {','.join(missing)}",
        )
        return
    _append(
        checks,
        f"env_{model.value}",
        PreflightStatus.PASSED if not missing else PreflightStatus.FAILED,
        "configured" if not missing else f"missing: {','.join(missing)}",
    )



def _check_verifier_env(checks: list[PreflightCheck], env: Mapping[str, str]) -> None:
    required = (
        "MHAL_VERIFIER_PROVIDER",
        "MHAL_VERIFIER_BASE_URL",
        "MHAL_VERIFIER_API_KEY",
        "MHAL_VERIFIER_MODEL",
    )
    missing = tuple(name for name in required if not env.get(name))
    _append(
        checks,
        "env_verifier",
        PreflightStatus.PASSED if not missing else PreflightStatus.FAILED,
        "configured" if not missing else f"missing: {','.join(missing)}",
    )



def _check_budget(checks: list[PreflightCheck], env: Mapping[str, str]) -> None:
    provider = env.get("MHAL_MODEL_A_PROVIDER", "")
    unbilled = provider in {"local", "local_openai_compatible", "vllm_local", "unbilled"}
    if unbilled:
        _append(checks, "cost_budget", PreflightStatus.PASSED, "local_or_unbilled_provider")
        return
    budget = env.get("MHAL_MAX_COST_USD")
    _append(
        checks,
        "cost_budget",
        PreflightStatus.PASSED if budget else PreflightStatus.FAILED,
        "configured" if budget else "missing MHAL_MAX_COST_USD for billable full run",
    )



def _check_model_endpoint(
    checks: list[PreflightCheck],
    model: ModelRole,
    env: Mapping[str, str],
    *,
    optional: bool,
) -> None:
    prefix = "MHAL_MODEL_A" if model is ModelRole.MODEL_A else "MHAL_MODEL_B"
    base_url = env.get(f"{prefix}_BASE_URL")
    model_name = env.get(f"{prefix}_NAME")
    api_key = env.get(f"{prefix}_API_KEY")
    if not base_url or not model_name or not api_key:
        status = PreflightStatus.WARNING if optional else PreflightStatus.FAILED
        _append(checks, f"endpoint_{model.value}", status, "endpoint configuration incomplete")
        return
    _check_openai_compatible(
        checks,
        name=f"endpoint_{model.value}",
        base_url=base_url,
        model_name=model_name,
        api_key_env_var=f"{prefix}_API_KEY",
    )



def _check_verifier_endpoint(checks: list[PreflightCheck], env: Mapping[str, str]) -> None:
    base_url = env.get("MHAL_VERIFIER_BASE_URL")
    model_name = env.get("MHAL_VERIFIER_MODEL")
    api_key = env.get("MHAL_VERIFIER_API_KEY")
    if not base_url or not model_name or not api_key:
        _append(
            checks,
            "endpoint_verifier",
            PreflightStatus.FAILED,
            "endpoint configuration incomplete",
        )
        return
    _check_openai_compatible(
        checks,
        name="endpoint_verifier",
        base_url=base_url,
        model_name=model_name,
        api_key_env_var="MHAL_VERIFIER_API_KEY",
    )



def _check_openai_compatible(
    checks: list[PreflightCheck],
    *,
    name: str,
    base_url: str,
    model_name: str,
    api_key_env_var: str,
) -> None:
    backend = OpenAICompatibleBackend(
        OpenAICompatibleConfig(
            base_url=base_url,
            model_name=model_name,
            api_key_env_var=api_key_env_var,
            max_tokens=128,
            timeout_seconds=10.0,
        )
    )
    try:
        response = backend.check_connection()
        AgentDecision.model_validate_json(response.raw_text)
    except (ModelBackendError, ValueError) as exc:
        _append(checks, name, PreflightStatus.FAILED, exc.__class__.__name__)
        return
    _append(checks, name, PreflightStatus.PASSED, "structured_json_supported")



def _config_hash(config: ExperimentConfig) -> str:
    import hashlib

    payload = json.dumps(
        config.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
