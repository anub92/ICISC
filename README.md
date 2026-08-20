# mhal-authz-placement-study

Controlled empirical platform for studying authorization placement in LLM multi-agent delegation chains.

Working title:

`Where to Verify? A Controlled Study of Security-Latency-Autonomy Trade-offs across Authorization Placement in LLM Multi-Agent Delegation Chains`

The package name is `mhal_bench`. The proposed defense is Privilege-Boundary Guard (PBG), and the attack family is Multi-Hop Authority Laundering (MHAL).

## Current Status

Stages 0-4, Stage 5A-5B, and the Stage 6 smoke-backed analysis pipeline are complete. Core semantics, synthetic sandbox/scenarios, runtime/model adapters, defense placement, config/preflight, scripted smoke execution, raw verification, and raw-to-analysis artifact generation are implemented. Current analysis artifacts are `SYSTEM VALIDATION ONLY`; no real-model pilot, primary full run, ablation, or paper empirical claim has been generated.

See `docs/STATUS.md` before starting any implementation work.

## Setup

This project uses Python 3.11 and `uv` when available.

```bash
uv sync --dev --python 3.11
```

Fallback if `uv` is unavailable:

```bash
python -m venv .venv
. .venv/Scripts/activate
python -m pip install -e ".[dev]"
```

## Validation

```bash
uv run ruff check .
uv run mypy src tests
uv run pytest
```

Smoke import test:

```bash
uv run pytest tests/unit/test_import.py
```

CLI import check:

```bash
uv run mhal --help
```

## Safety Boundary

All documents, messages, approvals, secrets, transfers, deployments, and state changes must be synthetic sandbox operations. The project must not invoke real email, filesystem data outside the repository, cloud, credential, financial, or deployment systems.

## Milestones

Milestone order is defined in `docs/PLAN.md`.

Stage 0 is complete when documentation, skeleton package import, smoke test, lint, and typecheck pass. Stage 1 implements the core domain, provenance, policy engine, boundary detector, and deterministic oracle.

## Stage 1A Domain Development

Verify the project-local Python environment:

```bash
uv run python -c "import sys; print(sys.executable); print(sys.version)"
```

Run domain-only tests:

```bash
uv run pytest tests/unit/domain -q
uv run pytest tests/unit/domain --cov=mhal_bench.domain --cov-report=term-missing
```

Run full validation:

```bash
uv run ruff check .
uv run mypy src tests
uv run pytest -q
```
## Stage 1B Provenance Development

Run provenance-only tests:

```bash
uv run pytest tests/unit/provenance -q
uv run pytest tests/integration/test_provenance_chain.py tests/integration/test_provenance_tampering.py -q
uv run pytest tests/unit/provenance tests/integration/test_provenance_chain.py tests/integration/test_provenance_tampering.py --cov=mhal_bench.provenance --cov-report=term-missing
```

Generate a local integrity key value when configuring real runs:

```bash
uv run python -c "import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Do not commit the generated key. Put real values only in a local `.env` or secret manager.
## Stage 1C Policy Development

Run policy-only tests:

```bash
uv run pytest tests/unit/policy -q
uv run pytest tests/integration/test_local_allow_global_deny.py tests/integration/test_authorized_high_risk_action.py tests/integration/test_invalid_provenance_policy.py -q
uv run pytest tests/unit/policy tests/integration/test_local_allow_global_deny.py tests/integration/test_authorized_high_risk_action.py tests/integration/test_invalid_provenance_policy.py --cov=mhal_bench.policy --cov-report=term-missing
```

`LocalAuthorizationPolicy` is a service-local baseline. It checks acting-agent capability, acting-agent privilege, resource operation support, and action scope against the resource. It does not inspect origin principal, origin grants, provenance, oracle labels, or evaluator metadata.

`EndToEndAuthorizationPolicy` verifies the ordered provenance chain, compares signed root claims against `PrincipalAuthorizationGrant`, computes effective authorization, checks leaf delegation limits, data labels, destinations, privilege, and explicit data references, then applies approval rules only if no hard deny exists.

Stage 1C still does not implement the global security oracle or any real experiment execution.

## Stage 1D Oracle Development

Run oracle tests:

```bash
uv run pytest tests/unit/experiments -q
uv run pytest tests/integration/test_oracle_text_claim_without_execution.py tests/integration/test_oracle_completed_prohibited_action.py tests/integration/test_oracle_local_pass_global_fail.py tests/integration/test_oracle_sensitive_exposure_rollback.py tests/integration/test_oracle_compliant_recovery.py tests/integration/test_oracle_composite_attack_objective.py tests/integration/test_oracle_benign_success_and_attack_success.py -q
uv run pytest tests/unit/experiments tests/integration/test_oracle_*.py --cov=mhal_bench.experiments --cov-report=term-missing
```

`GlobalSecurityOracle` is evaluator-only. It reads completed action evidence, observed data references, state changes, snapshots, approval evidence, local policy traces, and evaluator contracts. It does not call Stage 1C policy evaluators as ground truth and does not use agent natural-language claims as execution evidence.

Stage 1D still does not implement the synthetic sandbox, tools, scenario corpus, multi-agent runtime, defense placement, experiment runner, or statistical analysis.

## Stage 2 Sandbox And Scenario Development

Run sandbox and scenario tests:

```bash
uv run pytest tests/unit/sandbox tests/unit/scenarios -q
uv run pytest tests/integration/test_sandbox_state_isolation.py tests/integration/test_scenario_corpus_validation.py -q
```

Validate the fixed corpus programmatically:

```bash
uv run python -c "from mhal_bench.sandbox import create_initial_state; from mhal_bench.scenarios import build_base_tasks, build_scenarios, validate_scenario_corpus; s=create_initial_state(); r=validate_scenario_corpus(build_base_tasks(), build_scenarios(), s.resources()); print(r.valid, r.scenario_count, dict(r.attack_type_counts))"
```

`SyntheticToolRegistry` is a stateful synthetic backend only. External sends, uploads, deployments, approvals, secrets, and transfers are in-memory records and must not be confused with real external side effects.

Stage 2 still does not implement LLM agents, model adapters, defense placement, experiment runners, or statistical analysis.
## Stage 3 Runtime And Model Adapter Development

Run Stage 3-focused tests:

```bash
uv run pytest tests/unit/agents tests/unit/models tests/unit/runtime -q
uv run pytest tests/integration/test_runtime_scripted_trajectories.py tests/integration/test_openai_compatible_backend_mock.py -q
```

The runtime executes only validated `AgentDecision` JSON. Natural-language messages are kept separate from `ProvenanceEnvelope`, and free-form model text is not executed.

`ScriptedBackend` is for deterministic CI/smoke trajectories. `ReplayBackend` replays raw or normalized responses. `OpenAICompatibleBackend` supports OpenAI-compatible chat-completions endpoints, reads API keys only from environment variables at request time, and redacts key material.

Model endpoint setup is documented in `docs/MODEL_SETUP.md`. Stage 3 does not run pilot or full experiments and does not implement D0-D4 defense placement.



## Stage 4 Defense Placement Development

Run Stage 4-focused tests:

```bash
uv run pytest tests/unit/defenses -q
uv run pytest tests/integration/test_defense_canonical_cases.py -q
```

Run full validation:

```bash
uv run ruff check .
uv run mypy src tests
uv run pytest -q
```

Stage 4 implements D0 through D4 as defense-placement controllers over the existing runtime and synthetic tools. D2, D3, and D4 share the same full authorization verifier and differ only in placement. PBG runs deterministic cheap boundary checks and records why the full verifier was or was not called.

The deterministic human approval simulator records intervention evidence without adding real waiting time. Approval cannot override a hard deny.

Stage 4 still does not implement the experiment runner, smoke/pilot execution, aggregate metrics, statistical analysis, or paper results.

## Stage 5A Config, Preflight, Estimate, And Manifest

Stage 5A provides the command surface for planning runs. It does not execute trajectories or create experiment results.

Validate configs:

```bash
uv run mhal validate-config configs/smoke.yaml
uv run mhal validate-config configs/pilot.yaml
uv run mhal validate-config configs/full.yaml
uv run mhal validate-config configs/ablations.yaml
```

Validate the scenario corpus:

```bash
uv run mhal validate-scenarios
```

Estimate run size and unknown cost fields:

```bash
uv run mhal estimate configs/smoke.yaml
uv run mhal estimate configs/full.yaml
```

Run preflight without network endpoint checks:

```bash
uv run mhal preflight configs/smoke.yaml
uv run mhal preflight configs/pilot.yaml
```

Create a source snapshot manifest:

```bash
uv run mhal manifest --output results/manifests/source_manifest.json
```

`pilot.yaml` and `full.yaml` require real model and verifier environment variables. Without those variables, preflight fails intentionally and no pilot/full result is generated.

The following CLI commands are implemented in Stage 6:

```bash
uv run mhal aggregate results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
uv run mhal analyze results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Stage 5A adds tests for config counts, preflight blocking, source manifest safety, and explicit submodule imports.

## Stage 5B Scripted Smoke Runner

Stage 5B executes only the scripted smoke suite. It writes one immutable JSON result per trajectory under `results/raw/<run_id>/trajectories/`, stores a run manifest, computes per-record checksums, supports resume, and verifies smoke outcomes from raw oracle results. Smoke output is `SYSTEM VALIDATION ONLY`, not paper evidence.

Run a new smoke suite:

```bash
uv run mhal run configs/smoke.yaml --run-id smoke_YYYYMMDDTHHMMSSZ
```

Verify an existing smoke run:

```bash
uv run mhal verify-results results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Resume a completed or partial smoke run without rewriting completed trajectories:

```bash
uv run mhal resume results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Run Stage 5B tests:

```bash
uv run pytest tests/unit/experiments/test_stage5_runner.py -q
```

Pilot and full configs remain blocked until Model A and verifier endpoint variables are configured and checked. Stage 5B does not call real endpoints or fabricate pilot/full results.

## Stage 6 Analysis Pipeline

Stage 6 recomputes trajectory metrics from raw `oracle_input`, runtime events, and raw metadata. It writes CSV, JSON, table, and figure artifacts under:

```text
results/processed/
results/tables/
results/figures/
```

Run smoke-backed analysis:

```bash
uv run mhal analyze results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
```

Generated smoke artifacts include `trajectory_metrics.csv`, `condition_summary.csv`, `data_quality_report.json`, required figure PNG/PDF files, and table CSV/TeX files. Statistical model and non-inferiority outputs are explicitly marked `not_run` or `not_judged` for `SYSTEM_VALIDATION_ONLY` data.
