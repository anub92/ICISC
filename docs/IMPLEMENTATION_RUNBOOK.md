# Implementation Runbook

## Environment

Use Python 3.11. Use `uv` if installed. Do not mix package managers inside this project.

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

## Milestone Workflow

1. Read the required documents listed in `AGENTS.md`.
2. Verify actual files and tests before trusting `docs/STATUS.md`.
3. Work only on the current milestone in `docs/PLAN.md`.
4. Run lint, typecheck, and tests.
5. Update `docs/STATUS.md`.
6. Record important decisions in `docs/DECISIONS.md`.
7. Stop at the end of the milestone.

## Safety

Only synthetic sandbox state may be mutated. The code must not call real email, real cloud APIs, real filesystem targets outside this repository, real credentials, real finance systems, or real deployment systems.

## Results

Do not overwrite raw results. Do not mix smoke, pilot, primary, and ablation outputs. Do not invent missing model results.

## Stage 1 Entry Conditions

- Stage 0 validation passes.
- Required docs exist.
- Package import works.
- Smoke import test passes.
- `ruff` and `mypy` pass on the skeleton.

## Stage 5A Run Planning Commands

Stage 5A is safe to run without model endpoints because it does not execute trajectories by default.

```bash
uv run mhal validate-config configs/smoke.yaml
uv run mhal validate-config configs/pilot.yaml
uv run mhal validate-config configs/full.yaml
uv run mhal validate-config configs/ablations.yaml
uv run mhal validate-scenarios
uv run mhal estimate configs/smoke.yaml
uv run mhal preflight configs/smoke.yaml
```

Use endpoint checks only after model configuration is intentionally set:

```bash
uv run mhal preflight configs/pilot.yaml --check-endpoints
```

## Stage 5B Scripted Smoke Execution

Stage 5B enables result-safe execution for the scripted smoke suite only.

Run and verify smoke:

```bash
uv run mhal run configs/smoke.yaml --run-id smoke_YYYYMMDDTHHMMSSZ
uv run mhal verify-results results/raw/smoke_YYYYMMDDTHHMMSSZ --config configs/smoke.yaml
```

Resume a completed or partial smoke run:

```bash
uv run mhal resume results/raw/smoke_YYYYMMDDTHHMMSSZ --config configs/smoke.yaml
```

Inspect the validated local smoke run:

```bash
uv run mhal verify-results results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Do not treat scripted smoke results as pilot, primary, ablation, or paper evidence.

## Pilot And Full Execution Gate

Pilot and full execution remain blocked until real model endpoints are configured and intentionally checked.

Before any real-model pilot:

```bash
uv run mhal preflight configs/pilot.yaml
uv run mhal preflight configs/pilot.yaml --check-endpoints
```

Before any primary full run:

```bash
uv run mhal preflight configs/full.yaml
```

Do not run primary full experiments until smoke verification, model endpoint health checks, budget checks, and defense fairness checks pass.

## Stage 6 Analysis Commands

Aggregate raw smoke records into CSV/JSON/table artifacts without figures:

```bash
uv run mhal aggregate results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Run full smoke-backed analysis with figures and tables:

```bash
uv run mhal analyze results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Smoke-backed analysis validates the pipeline only. Do not interpret it as a real-model pilot or primary full result.
