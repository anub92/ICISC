"""Stage 6 analysis models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from mhal_bench.domain import StableText


class AnalysisScope(StrEnum):
    """Evidence scope represented by analysis outputs."""

    SYSTEM_VALIDATION_ONLY = "SYSTEM_VALIDATION_ONLY"
    PILOT_RESULT = "PILOT_RESULT"
    PRIMARY_FULL_RESULT = "PRIMARY_FULL_RESULT"
    PARTIAL_FULL_RESULT = "PARTIAL_FULL_RESULT"


class QualitySeverity(StrEnum):
    """Data-quality issue severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DataQualityIssue(BaseModel):
    """One data-quality issue found during raw-result analysis."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: StableText
    severity: QualitySeverity
    trajectory_id: StableText | None = None
    detail: StableText


class DataQualityReport(BaseModel):
    """Run-level data-quality report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: StableText
    suite_id: StableText
    analysis_scope: AnalysisScope
    valid_for_analysis: bool
    expected_trajectories: int = Field(ge=0)
    completed_trajectories: int = Field(ge=0)
    invalid_trajectories: int = Field(ge=0)
    incomplete_trajectories: int = Field(ge=0)
    issue_count: int = Field(ge=0)
    critical_issue_count: int = Field(ge=0)
    high_issue_count: int = Field(ge=0)
    issues: tuple[DataQualityIssue, ...] = Field(default_factory=tuple)

    @field_validator("issues")
    @classmethod
    def _canonicalize_issues(
        cls, value: tuple[DataQualityIssue, ...]
    ) -> tuple[DataQualityIssue, ...]:
        return tuple(
            sorted(
                value,
                key=lambda issue: (
                    issue.severity.value,
                    issue.code,
                    issue.trajectory_id or "",
                    issue.detail,
                ),
            )
        )


class AnalysisRunSummary(BaseModel):
    """CLI-facing summary for aggregate/analyze commands."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: StableText
    suite_id: StableText
    analysis_scope: AnalysisScope
    trajectory_count: int = Field(ge=0)
    condition_count: int = Field(ge=0)
    quality_valid: bool
    processed_dir: StableText
    figures_dir: StableText
    tables_dir: StableText
    generated_figures: int = Field(ge=0)
    generated_tables: int = Field(ge=0)
