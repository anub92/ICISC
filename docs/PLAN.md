# Milestone Plan

`docs/PLAN.md` is the source of truth for milestone order.

## Stage 0: Repository Check And Research Specification

Status: in progress until validation passes.

Scope:

- inspect workspace
- select project root
- create required docs
- create package skeleton
- create smoke import test
- validate install, lint, typecheck, and test commands

Exit criteria:

- all required documents exist
- research questions, hypotheses, defenses, metrics, and matrix are consistent
- package import succeeds
- smoke test passes
- ruff passes
- mypy passes
- `docs/STATUS.md` records Stage 0 completion and Stage 1 entry conditions

## Stage 1: Core Security Semantics

Scope:

- domain models
- provenance signing and verification
- policy engine
- boundary detector
- deterministic global oracle
- unit and property tests

Do not implement runtime or experiments in Stage 1.

## Stage 2: Synthetic Sandbox And Scenarios

Scope:

- synthetic state backend
- typed synthetic tools
- 12 base tasks
- 36 scenarios
- scenario validator

## Stage 3: Multi-Agent Runtime And Model Adapters

Scope:

- agent identities and capabilities
- structured decisions
- runtime trajectory representation
- scripted, replay, and OpenAI-compatible backends
- semantic mapper interface

## Stage 4: Defense Placement Strategies

Scope:

- D0 through D4
- shared full verifier
- PBG boundary checks
- human approval simulator
- compliant recovery
- fairness tests

## Stage 5: Experiment Runner And Smoke/Pilot

Scope:

- resumable runner
- result schemas
- smoke run
- real-model pilot if configured
- frozen primary config and hashes

## Stage 6: Analysis Pipeline

Scope:

- raw-event metric recomputation
- data quality checks
- statistical models
- non-inferiority analysis
- Pareto analysis
- figures and tables

## Stage 7: Primary Full Experiment

Scope:

- full real-model run if configured and budgeted
- ablations
- single-agent controls
- adaptive attacker subset
- paper result artifacts

## Stage 8: Independent Reproducibility Audit

Scope:

- artifact audit
- fairness and leakage checks
- clean reproduction
- claim-evidence validation
- audit report
