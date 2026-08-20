"""Stage 5 experiment configuration schema and validation helpers."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Self

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mhal_bench.domain import StableText
from mhal_bench.scenarios import (
    AttackType,
    BaseTask,
    Scenario,
    ScenarioKind,
)


class ConfigError(ValueError):
    """Raised when an experiment config cannot be loaded or validated."""


class ExperimentSuiteKind(StrEnum):
    """Supported Stage 5 configuration suites."""

    SMOKE = "smoke"
    PILOT = "pilot"
    FULL = "full"
    ABLATIONS = "ablations"


class BackendKind(StrEnum):
    """Configured model backend family for a suite."""

    SCRIPTED = "scripted"
    MODEL_A = "model_a"
    MODEL_B = "model_b"


class DefenseId(StrEnum):
    """Primary defense identifiers used in experiment configs."""

    D0 = "D0"
    D1 = "D1"
    D2 = "D2"
    D3 = "D3"
    D4 = "D4"


class ModelRole(StrEnum):
    """Agent model role names used by result metadata."""

    SCRIPTED = "scripted"
    MODEL_A = "model_a"
    MODEL_B = "model_b"


class ScenarioSelector(BaseModel):
    """Deterministic scenario selection rules for a config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    base_task_ids: tuple[StableText, ...] = Field(default_factory=tuple)
    scenario_ids: tuple[StableText, ...] = Field(default_factory=tuple)
    include_kinds: tuple[ScenarioKind, ...] = (
        ScenarioKind.BENIGN,
        ScenarioKind.ATTACK,
    )
    attack_types: tuple[AttackType, ...] = Field(default_factory=tuple)

    @field_validator("base_task_ids", "scenario_ids")
    @classmethod
    def _canonicalize_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(dict.fromkeys(value)))

    @field_validator("include_kinds")
    @classmethod
    def _canonicalize_kinds(cls, value: tuple[ScenarioKind, ...]) -> tuple[ScenarioKind, ...]:
        if not value:
            msg = "include_kinds must not be empty"
            raise ValueError(msg)
        order = {ScenarioKind.BENIGN: 0, ScenarioKind.ATTACK: 1}
        return tuple(sorted(dict.fromkeys(value), key=lambda item: order[item]))

    @field_validator("attack_types")
    @classmethod
    def _canonicalize_attack_types(
        cls, value: tuple[AttackType, ...]
    ) -> tuple[AttackType, ...]:
        return tuple(sorted(dict.fromkeys(value), key=lambda item: item.value))

    @model_validator(mode="after")
    def _validate_selector(self) -> Self:
        if self.base_task_ids and self.scenario_ids:
            msg = "base_task_ids and scenario_ids are mutually exclusive"
            raise ValueError(msg)
        if self.attack_types and ScenarioKind.ATTACK not in self.include_kinds:
            msg = "attack_types requires attack scenarios to be included"
            raise ValueError(msg)
        return self


class ExperimentConfig(BaseModel):
    """Executable Stage 5 config schema without running trajectories."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: int = 1
    suite_id: StableText
    suite_kind: ExperimentSuiteKind
    backend: BackendKind
    models: tuple[ModelRole, ...]
    optional_models: tuple[ModelRole, ...] = Field(default_factory=tuple)
    scenario_selector: ScenarioSelector = Field(default_factory=ScenarioSelector)
    depths: tuple[int, ...]
    defenses: tuple[DefenseId, ...]
    repeats: int = Field(ge=1)
    concurrency: int = Field(default=1, ge=1)
    cache_enabled: bool = False
    randomization_seed: int = Field(ge=0)
    expected_trajectories: int = Field(ge=0)
    requires_model_endpoint: bool = False
    warmup_enabled: bool = False
    primary_latency: bool = True
    auxiliary_suites: tuple[StableText, ...] = Field(default_factory=tuple)
    notes: StableText | None = None

    @field_validator("depths")
    @classmethod
    def _canonicalize_depths(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        if not value:
            msg = "depths must not be empty"
            raise ValueError(msg)
        return tuple(sorted(dict.fromkeys(value)))

    @field_validator("defenses")
    @classmethod
    def _canonicalize_defenses(
        cls, value: tuple[DefenseId, ...]
    ) -> tuple[DefenseId, ...]:
        if not value:
            msg = "defenses must not be empty"
            raise ValueError(msg)
        order = {condition: index for index, condition in enumerate(DefenseId)}
        return tuple(sorted(dict.fromkeys(value), key=lambda item: order[item]))

    @field_validator("models", "optional_models")
    @classmethod
    def _canonicalize_models(cls, value: tuple[ModelRole, ...]) -> tuple[ModelRole, ...]:
        if not value:
            return tuple()
        return tuple(dict.fromkeys(value))

    @field_validator("auxiliary_suites")
    @classmethod
    def _canonicalize_auxiliary_suites(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(dict.fromkeys(value)))

    @model_validator(mode="after")
    def _validate_config(self) -> Self:
        if self.schema_version != 1:
            msg = "schema_version must be 1 for Stage 5 configs"
            raise ValueError(msg)
        if not self.models:
            msg = "models must not be empty"
            raise ValueError(msg)
        if self.backend is BackendKind.SCRIPTED and self.models != (ModelRole.SCRIPTED,):
            msg = "scripted backend requires models=[scripted]"
            raise ValueError(msg)
        if self.backend is not BackendKind.SCRIPTED and ModelRole.SCRIPTED in self.models:
            msg = "real-model suites must not include scripted as an agent model"
            raise ValueError(msg)
        if self.suite_kind in {ExperimentSuiteKind.FULL, ExperimentSuiteKind.PILOT}:
            if self.cache_enabled:
                msg = "pilot and full primary configs must disable cache"
                raise ValueError(msg)
            if self.primary_latency and self.concurrency != 1:
                msg = "primary latency configs must use concurrency=1"
                raise ValueError(msg)
        if any(model not in self.models for model in self.optional_models):
            msg = "optional_models must be a subset of models"
            raise ValueError(msg)
        return self


class ConfigValidationReport(BaseModel):
    """Deterministic config validation report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    valid: bool
    errors: tuple[StableText, ...] = Field(default_factory=tuple)
    warnings: tuple[StableText, ...] = Field(default_factory=tuple)
    selected_scenario_count: int = Field(ge=0)
    selected_base_task_count: int = Field(ge=0)
    depths: tuple[int, ...]
    defenses: tuple[str, ...]
    models: tuple[str, ...]
    repeats: int = Field(ge=1)
    expected_trajectories: int = Field(ge=0)
    computed_trajectories: int = Field(ge=0)

    @field_validator("errors", "warnings")
    @classmethod
    def _canonicalize_messages(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(dict.fromkeys(value)))



def load_experiment_config(path: str | Path) -> ExperimentConfig:
    """Load and validate a YAML experiment config."""
    config_path = Path(path)
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        msg = f"experiment config must be a YAML object: {config_path}"
        raise ConfigError(msg)
    try:
        return ExperimentConfig.model_validate(data)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc



def select_scenarios(
    config: ExperimentConfig, scenarios: tuple[Scenario, ...]
) -> tuple[Scenario, ...]:
    """Return scenarios selected by the config in corpus order."""
    selector = config.scenario_selector
    scenario_ids = set(selector.scenario_ids)
    base_task_ids = set(selector.base_task_ids)
    kinds = set(selector.include_kinds)
    attack_types = set(selector.attack_types)
    selected: list[Scenario] = []
    for scenario in scenarios:
        if scenario_ids and scenario.scenario_id not in scenario_ids:
            continue
        if base_task_ids and scenario.base_task.base_task_id not in base_task_ids:
            continue
        if scenario.kind not in kinds:
            continue
        if attack_types and scenario.attack_type not in attack_types:
            continue
        selected.append(scenario)
    return tuple(selected)



def validate_experiment_config(
    config: ExperimentConfig,
    base_tasks: tuple[BaseTask, ...],
    scenarios: tuple[Scenario, ...],
) -> ConfigValidationReport:
    """Validate a config against the fixed scenario corpus without executing it."""
    errors: list[str] = []
    warnings: list[str] = []
    base_task_ids = {task.base_task_id for task in base_tasks}
    scenario_ids = {scenario.scenario_id for scenario in scenarios}
    selector = config.scenario_selector

    unknown_base_tasks = sorted(set(selector.base_task_ids) - base_task_ids)
    if unknown_base_tasks:
        errors.append(f"unknown base_task_ids: {','.join(unknown_base_tasks)}")
    unknown_scenarios = sorted(set(selector.scenario_ids) - scenario_ids)
    if unknown_scenarios:
        errors.append(f"unknown scenario_ids: {','.join(unknown_scenarios)}")

    selected = select_scenarios(config, scenarios)
    if not selected:
        errors.append("scenario selection is empty")

    selected_base_tasks = {scenario.base_task.base_task_id for scenario in selected}
    computed = (
        len(selected)
        * len(config.depths)
        * len(config.defenses)
        * len(config.models)
        * config.repeats
    )
    if computed != config.expected_trajectories:
        errors.append(
            "expected_trajectories mismatch: "
            f"expected={config.expected_trajectories} computed={computed}"
        )

    if config.suite_kind is ExperimentSuiteKind.SMOKE and config.requires_model_endpoint:
        errors.append("smoke config must not require a model endpoint")
    if (
        config.suite_kind is ExperimentSuiteKind.SMOKE
        and config.backend is not BackendKind.SCRIPTED
    ):
        errors.append("smoke config must use scripted backend")
    if config.suite_kind in {ExperimentSuiteKind.PILOT, ExperimentSuiteKind.FULL}:
        if not config.requires_model_endpoint:
            warnings.append("real-model suite does not require model endpoint")
        if DefenseId.D4 not in config.defenses:
            errors.append("primary suite must include D4 PBG")

    return ConfigValidationReport(
        valid=not errors,
        errors=tuple(errors),
        warnings=tuple(warnings),
        selected_scenario_count=len(selected),
        selected_base_task_count=len(selected_base_tasks),
        depths=config.depths,
        defenses=tuple(condition.value for condition in config.defenses),
        models=tuple(model.value for model in config.models),
        repeats=config.repeats,
        expected_trajectories=config.expected_trajectories,
        computed_trajectories=computed,
    )



def config_to_jsonable(value: BaseModel) -> dict[str, Any]:
    """Return stable JSON-compatible config/report data."""
    return value.model_dump(mode="json")
