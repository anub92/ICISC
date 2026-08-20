# Reproducibility

## Environment

- Python: 3.11
- Package manager: `uv`
- Package layout: `src`

Install:

```bash
uv sync --dev --python 3.11
```

Validate:

```bash
uv run ruff check .
uv run mypy src tests
uv run pytest
```

## Reproduction Principles

- Every trajectory must record config hash, prompt hash, code hash or source snapshot hash, Python version, OS metadata, package versions, model identifiers, and checksums.
- Warm-up outputs are stored separately and excluded from primary metrics.
- Raw results are immutable. Re-running the same run id must fail instead of overwriting.
- Partial runs must be distinguishable from completed runs.
- Scripted smoke outputs must not be labeled as real model outputs.

## Stage 0 State

No experimental result exists yet. Reproducibility validation is limited to environment setup and import-level tests.

## Stage 5B Scripted Smoke Reproduction

Stage 5B can reproduce the scripted smoke suite without model endpoints. The smoke suite is system validation only and must not be used as paper evidence.

Run a new smoke suite:

```bash
uv run mhal run configs/smoke.yaml --run-id smoke_YYYYMMDDTHHMMSSZ
```

Verify an existing smoke run:

```bash
uv run mhal verify-results results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Resume a completed or partial smoke run:

```bash
uv run mhal resume results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Expected Stage 5B validation properties:

- exactly 60 completed trajectories for `configs/smoke.yaml`
- one immutable JSON record per trajectory
- checksum verification succeeds for completed records
- duplicate, missing, corrupt, and `.partial` raw files are detected
- completed trajectories are skipped on resume
- D0-D4 each have 12 records
- D3 full verifier calls are greater than or equal to D4 calls in the smoke suite
- output is labeled scripted/system-validation, not real-model pilot or primary evidence

Pilot and full experiment reproduction require configured Model A and verifier endpoints. If those variables are absent, `configs/pilot.yaml` preflight is expected to fail with `blocked_by_model_configuration`, and no result should be created.

## Stage 6 Smoke Analysis Reproduction

Regenerate processed smoke analysis artifacts:

```bash
uv run mhal analyze results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

This writes:

- `results/processed/trajectory_metrics.csv`
- `results/processed/condition_summary.csv`
- `results/processed/data_quality_report.json`
- required figures under `results/figures/`
- required tables under `results/tables/`

The regenerated artifacts remain `SYSTEM_VALIDATION_ONLY`.
