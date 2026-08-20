"""Stage 6 analysis package."""

from mhal_bench.analysis.models import (
    AnalysisRunSummary,
    AnalysisScope,
    DataQualityIssue,
    DataQualityReport,
)
from mhal_bench.analysis.pipeline import (
    aggregate_run,
    noninferiority_rows,
    pareto_rows_from_summary,
    recompute_trajectory_metrics,
    statistical_model_rows,
    summarize_conditions,
)

__all__ = [
    "AnalysisRunSummary",
    "AnalysisScope",
    "DataQualityIssue",
    "DataQualityReport",
    "aggregate_run",
    "noninferiority_rows",
    "pareto_rows_from_summary",
    "recompute_trajectory_metrics",
    "statistical_model_rows",
    "summarize_conditions",
]
