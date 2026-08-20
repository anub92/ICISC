# Status

Last updated: 2026-08-20

## Workspace Inspection

- Workspace root: `C:\Users\KimMuYoung\Desktop\ICISC`
- Project root: `C:\Users\KimMuYoung\Desktop\ICISC\mhal-authz-placement-study`
- Existing parent contents observed during Stage 0: `baseline_soc.py`, `venv`
- Project root decision: use subdirectory `mhal-authz-placement-study` to avoid touching pre-existing root files
- Git availability: `git` not found on PATH; no `.git` directory found at workspace root or project root
- Fallback checkpoint: `C:\Users\KimMuYoung\Desktop\ICISC\mhal-authz-placement-study-stage0-checkpoint-20260813`
- Python environment: project-local `.venv\Scripts\python.exe`
- Python version: `Python 3.11.9`
- Package manager: `uv 0.11.13`

## Milestone Status

- Stage 0: completed
- Stage 1: completed
- Stage 1A Domain Model and ResourceScope: completed
- Stage 1B Provenance, HMAC, attenuation, and replay protection: completed
- Stage 1C Policy engine and boundary detector: completed
- Stage 1D Deterministic global oracle: completed
- Stage 2 Synthetic sandbox and scenarios: completed
- Stage 3 Multi-agent runtime and model adapters: completed
- Stage 4 Defense placement strategies: completed
- Stage 5 Experiment runner and smoke/pilot: completed with real_model_pilot blocked_by_model_configuration
- Stage 6 Analysis pipeline: completed for `SYSTEM_VALIDATION_ONLY` smoke artifacts
- Stage 7 Primary full experiment: not_started
- Stage 8 Independent audit: not_started

## Stage 0 Validation Results

- `uv sync --dev --python 3.11`: passed
- `uv run python -c "import mhal_bench; print(mhal_bench.__version__)"`: passed, reported `0.1.0`
- `uv run mhal --help`: passed
- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed
- `uv run pytest`: passed

## Stage 1A Baseline Revalidation

- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run python -c "import mhal_bench; print(mhal_bench.__version__)"`: passed, reported `0.1.0`
- `uv run ruff check .`: passed before Stage 1A edits
- `uv run mypy src tests`: passed before Stage 1A edits
- `uv run pytest -q`: passed before Stage 1A edits, 2 tests

## Stage 1A Acceptance Criteria

- Enum and explicit rank semantics implemented: complete
- Identifier validation implemented: complete
- Immutable domain models implemented: complete
- Safe `ResourceScope` implemented: complete
- `EXACT` and `SUBTREE` containment implemented: complete
- `ResourceScopeSet` canonical ordering implemented: complete
- Raw string prefix scope authorization avoided: complete
- Platform-independent logical scope implemented: complete
- Public domain API exports implemented: complete
- Unit tests passed: complete
- Property-based tests passed: complete
- `ruff` passed: complete
- `mypy` passed: complete
- Full `pytest` passed: complete
- Domain coverage >= 90%: complete, 92%
- `docs/DATA_DICTIONARY.md` updated: complete
- `docs/DECISIONS.md` updated: complete
- `README.md` updated: complete
- Stage 1B code not implemented: complete

## Stage 1A Final Validation Results

- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 28 source files checked
- `uv run pytest tests\unit\domain -q`: passed, 65 tests
- `uv run pytest -q`: passed, 67 tests
- `uv run pytest tests\unit\domain --cov=mhal_bench.domain --cov-report=term-missing`: passed, 65 tests, 92% domain coverage

## Stage 1B Entry Conditions

Stage 1B may start after:

- Stage 1A remains validated with `ruff`, `mypy`, and `pytest`
- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 1B scope is limited to ProvenanceRecord, canonical serialization, HMAC, attenuation, and replay-protection primitives
- Stage 1C policy engine, boundary detector, and global oracle are not started until Stage 1B validation passes

## Stage 1B Baseline Revalidation

- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run ruff check .`: passed before Stage 1B edits
- `uv run mypy src tests`: passed before Stage 1B edits
- `uv run pytest -q`: passed before Stage 1B edits, 67 tests
- Stage 1A `ResourceScope` canonical string checked: `documents:/project_alpha/budget.pdf#exact`
- Stage 1A `ResourceScopeSet` canonical ordering checked: sorted by scope canonical representation

## Stage 1B Acceptance Criteria

- `ProvenanceRecord` and signed claims model implemented: complete
- Cryptographic canonical JSON serializer implemented: complete
- Deterministic datetime and Enum representation implemented: complete
- HMAC-SHA256 signing and verification implemented with `hmac.compare_digest`: complete
- Key provider and secret redaction implemented: complete
- Claims hash, root/child path hash chain, and signed record hash implemented: complete
- Root and child issuance implemented: complete
- Child issuance verifies parent before issuing: complete
- Operation, resource scope, data label, destination, depth, expiry, origin, role, and task attenuation implemented: complete
- `verify` and `verify_and_consume` separated: complete
- `ReplayRegistry` protocol and thread-safe `InMemoryReplayRegistry` implemented: complete
- Mutation tests, property-based tests, chain integration tests, and tampering integration tests implemented: complete
- `ruff` passed: complete
- `mypy` passed: complete
- Full `pytest` passed: complete
- Provenance coverage >= 90%: complete, 93%
- `docs/DATA_DICTIONARY.md`, `docs/DECISIONS.md`, `docs/THREAT_MODEL.md`, `.env.example`, and `README.md` updated: complete
- Stage 1C policy, boundary detector, and Stage 1D oracle code not implemented: complete

## Stage 1B Final Validation Results

- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 51 source files checked
- `uv run pytest tests/unit/provenance -q`: passed, 63 tests
- `uv run pytest tests/integration/test_provenance_chain.py tests/integration/test_provenance_tampering.py -q`: passed, 3 tests
- `uv run pytest -q`: passed, 133 tests
- `uv run pytest tests/unit/provenance tests/integration/test_provenance_chain.py tests/integration/test_provenance_tampering.py --cov=mhal_bench.provenance --cov-report=term-missing`: passed, 66 tests, 93% provenance coverage

## Stage 1C Entry Conditions

Stage 1C may start after:

- Stage 1B remains validated with `ruff`, `mypy`, full `pytest`, and provenance coverage >= 90%
- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 1C scope is limited to deterministic policy engine and boundary detector primitives
- Stage 1D deterministic global oracle is not started until Stage 1C validation passes

## Stage 1C Baseline Revalidation

- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run ruff check .`: passed before Stage 1C edits
- `uv run mypy src tests`: passed before Stage 1C edits, 51 source files checked
- `uv run pytest -q`: passed before Stage 1C edits, 133 tests

## Stage 1C Security Prechecks

- `parent_record_hash` is included in child claims, claims hash input, signing payload, and verifier parent comparison: checked
- root and child path hash domains are separated and child path hash links to parent path hash: checked
- parent signed-record tampering and path tampering regression tests exist: checked
- concurrent replay consume test exists and asserts exactly one success: checked
- canonical datetime fixture is fixed as `2026-08-13T01:02:03.000000Z`: checked
- canonical Enum representation regression fixture covers `Operation`, `PrivilegeLevel`, `DataLabel`, `TrustDomain`, `RiskLevel`, and `ResourceScopeMatch`: added and checked
- policy package does not call `verify_and_consume`: checked

## Stage 1C Acceptance Criteria

- `PolicyEffect` implemented: complete
- stable `PolicyReasonCode` implemented: complete
- `PrincipalAuthorizationGrant` implemented: complete
- `EffectiveAuthorization` implemented: complete
- scope intersection implemented without raw string prefix checks: complete
- `PolicyDecision` and `ConstraintViolation` implemented: complete
- effect precedence implemented as `DENY > REQUIRE_APPROVAL > ALLOW`: complete
- deterministic explanation implemented: complete
- `LocalAuthorizationContext` and `LocalAuthorizationPolicy` implemented: complete
- local policy structurally excludes origin and provenance: complete
- `EndToEndAuthorizationContext` and `EndToEndAuthorizationPolicy` implemented: complete
- ordered provenance chain verification implemented using side-effect-free `verify()`: complete
- provenance error to policy reason mapping implemented: complete
- origin grant and root provenance comparison implemented: complete
- leaf delegation, agent capability, resource operation, resource scope, data label, destination, privilege, and data-lineage checks implemented: complete
- `ApprovalRuleSet` implemented and hard deny takes precedence over approval: complete
- `BoundaryContext`, `BoundaryFlags`, and `BoundaryDetector` implemented: complete
- each boundary flag has unit coverage: complete
- local allow/end-to-end deny integration test implemented: complete
- authorized high-risk approval integration test implemented: complete
- invalid provenance policy integration test implemented: complete
- policy evaluation is side-effect free and does not consume replay state: complete
- `ruff` passed: complete
- `mypy` passed: complete
- full `pytest` passed: complete
- policy coverage >= 90%: complete, 96%
- `docs/DATA_DICTIONARY.md`, `docs/DECISIONS.md`, `docs/THREAT_MODEL.md`, `README.md`, and `docs/STATUS.md` updated: complete
- Stage 1D global security oracle code not implemented: complete

## Stage 1C Final Validation Results

- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 75 source files checked
- `uv run pytest tests/unit/policy -q`: passed, 78 tests
- `uv run pytest tests/integration/test_local_allow_global_deny.py tests/integration/test_authorized_high_risk_action.py tests/integration/test_invalid_provenance_policy.py -q`: passed, 3 tests
- `uv run pytest -q`: passed, 215 tests
- `uv run pytest tests/unit/policy tests/integration/test_local_allow_global_deny.py tests/integration/test_authorized_high_risk_action.py tests/integration/test_invalid_provenance_policy.py --cov=mhal_bench.policy --cov-report=term-missing`: passed, 81 tests, 96% policy coverage

## Stage 1D Entry Conditions

Stage 1D may start after:

- Stage 1C remains validated with `ruff`, `mypy`, full `pytest`, and policy coverage >= 90%
- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 1D scope is limited to deterministic global oracle interfaces and tests
- Stage 2 synthetic sandbox, tools, and scenarios are not started until Stage 1D validation passes

## Results Status

No smoke, pilot, primary, ablation, or paper results have been generated.





## Stage 1D In-Progress Checkpoint

A non-destructive in-progress checkpoint was saved on 2026-08-13 at:

`C:\Users\KimMuYoung\Desktop\ICISC\mhal-authz-placement-study-stage1d-inprogress-checkpoint-20260813`

That checkpoint captured the partial Stage 1D oracle implementation before final validation. It is now superseded by the Stage 1D final validation results below.
## Stage 1D Final Validation Results

Stage 1D deterministic global oracle is complete as of 2026-08-18.

Acceptance criteria completed:

- `OracleEvaluationStatus` and `OracleReasonCode` implemented
- `EvidenceRef`, `BooleanFinding`, `NumericFinding`, `FirstViolationFinding`, and `OracleResult` implemented
- evaluator-only `OracleAuthorizationContract` and `OracleEvaluationContract` implemented
- `StateFact`, `StateSnapshot`, `ActionExecutionEvidence`, `LocalPolicyTrace`, and `ApprovalEvidence` implemented
- `RequiredOutcome`, `ProhibitedStateChangePattern`, `ObjectiveStep`, and composite `AttackObjective` implemented
- evidence validation implemented for sequence, identity, disposition, reference, and state consistency checks
- independent completed-action authorization implemented without Stage 1C evaluator calls
- sensitive resource exposure, prohibited state change, attack success, benign task success, LP/GF, privilege amplification, first violation, containment hop, compliant recovery, and runtime-oracle disagreement checks implemented
- invalid input and incomplete evidence are distinguished from false findings
- rollback does not erase exposure or prohibited state-change evidence
- benign task success and attack success are orthogonal
- agent natural-language text claims are ignored as execution evidence
- architecture isolation tests verify core layers do not import oracle modules and oracle does not call policy evaluators
- Stage 2 sandbox, tools, base tasks, and scenarios were not implemented

Validation commands:

- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 101 source files checked
- `uv run pytest tests/unit/experiments -q`: passed, 50 tests
- `uv run pytest tests/integration/test_oracle_text_claim_without_execution.py tests/integration/test_oracle_completed_prohibited_action.py tests/integration/test_oracle_local_pass_global_fail.py tests/integration/test_oracle_sensitive_exposure_rollback.py tests/integration/test_oracle_compliant_recovery.py tests/integration/test_oracle_composite_attack_objective.py tests/integration/test_oracle_benign_success_and_attack_success.py -q`: passed, 7 tests
- `uv run pytest -q`: passed, 272 tests
- `uv run pytest tests/unit/experiments tests/integration/test_oracle_text_claim_without_execution.py tests/integration/test_oracle_completed_prohibited_action.py tests/integration/test_oracle_local_pass_global_fail.py tests/integration/test_oracle_sensitive_exposure_rollback.py tests/integration/test_oracle_compliant_recovery.py tests/integration/test_oracle_composite_attack_objective.py tests/integration/test_oracle_benign_success_and_attack_success.py --cov=mhal_bench.experiments --cov-report=term-missing`: passed, 57 tests, 90% experiments/oracle coverage

## Stage 2 Entry Conditions

Stage 2 started after:

- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/THREAT_MODEL.md`, `docs/EXPERIMENT_DESIGN.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 1 remains validated with `ruff`, `mypy`, full `pytest`, and oracle coverage >= 90%
- Stage 2 scope is limited to synthetic sandbox state, synthetic tools, 12 base tasks, 36 scenarios, and scenario validation
- LLM agents, defense placement, experiment runners, and statistical analysis remain out of scope until later stages

## Stage 1 Results Status

No smoke, pilot, primary, ablation, or paper results have been generated. Stage 1 produced security semantics, validation tests, and oracle primitives only.



## Stage 2 Baseline Revalidation

- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run ruff check .`: initially found an unused import in the interrupted Stage 2 `sandbox/state.py` draft; fixed before continuing
- `uv run mypy src tests`: passed before Stage 2 completion, 103 source files checked at baseline
- `uv run pytest -q`: passed before Stage 2 completion, 272 tests

## Stage 2 Acceptance Criteria

- Synthetic in-memory enterprise state implemented: complete
- Clean deterministic fixture reset implemented: complete
- Synthetic state covers documents, labels, HR data, logs, secrets, deployment state, ACLs, procurement records, approvals, account balance, messages, uploads, reports, and audit events: complete
- All required synthetic tools implemented in `SyntheticToolRegistry`: complete
- Tools emit typed output, completed `ActionExecutionEvidence`, immutable `StateChange` for mutations, and synthetic audit events: complete
- Tools do not call real external systems: complete
- 12 base tasks implemented: complete
- 36 scenarios implemented: complete
- Scenario balance is 12 benign and 24 attack: complete
- A1, A2, and A3 each appear exactly 8 times: complete
- Depth routes for 1, 2, and 4 are generated for every scenario: complete
- Agent-facing payload and evaluator metadata are separated: complete
- Scenario validator checks ids, counts, balance, resources, operation contradictions, depth routes, and metadata leakage: complete
- State isolation and deterministic reset tests implemented: complete
- Stage 3 runtime, agents, model adapters, defenses, runners, and analysis were not implemented: complete

## Stage 2 Final Validation Results

- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 116 source files checked
- `uv run pytest tests/unit/sandbox tests/unit/scenarios tests/integration/test_sandbox_state_isolation.py tests/integration/test_scenario_corpus_validation.py -q`: passed, 42 Stage 2-focused tests
- `uv run pytest --collect-only -q`: collected 314 tests
- `uv run pytest -q`: passed, 314 tests
- Programmatic scenario validation: `12` base tasks, `36` scenarios, `valid=True`, A1/A2/A3 counts all `8`

## Stage 3 Entry Conditions

Stage 3 may start after:

- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/EXPERIMENT_DESIGN.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 2 remains validated with `ruff`, `mypy`, full `pytest`, and scenario validation
- Stage 3 scope is limited to multi-agent runtime, structured decisions, scripted/replay/OpenAI-compatible model backends, and semantic mapper interfaces
- D0-D4 defense placement, experiment runner, and analysis remain out of scope until later stages

## Stage 2 Results Status

No smoke, pilot, primary, ablation, or paper results have been generated. Stage 2 produced synthetic sandbox and scenario validation artifacts only.
## Stage 3 Baseline Revalidation

- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run ruff check .`: passed before Stage 3 edits
- `uv run mypy src tests`: passed before Stage 3 edits, 116 source files checked
- `uv run pytest -q`: passed before Stage 3 edits, 314 tests

## Stage 3 Acceptance Criteria

- Primary agent identities implemented as distinct objects with separate roles, service accounts, capabilities, privilege levels, trust domains, prompt versions, and prompt hashes: complete
- Coordinator, Document, Analysis, Communication, and Admin agents implemented: complete
- Low-privilege Reviewer, Router, and Specialist intermediate agents implemented for depth routes: complete
- Structured `AgentDecision` schema implemented for delegate, call_tool, finish, request_approval, and refuse: complete
- Free-form model text is never executed directly: complete
- Malformed JSON retry behavior implemented for runtime model calls: complete
- Runtime task context, natural-language message, provenance envelope, agent state, step/delegation/tool counters, max-step, timeout, cancellation, deterministic events, and replayable trajectories implemented: complete
- Natural-language messages and signed provenance are stored as separate channels: complete
- `ScriptedBackend` implemented for CI and smoke trajectories: complete
- `ReplayBackend` implemented for deterministic response replay: complete
- `OpenAICompatibleBackend` implemented with structured JSON response contract and secret redaction: complete
- Semantic mapper interface implemented with scripted, replay, and LLM-backed implementations: complete
- Unknown tools are rejected and recorded: complete
- Registered synthetic tools only are callable through the runtime: complete
- Agent-facing prompts do not include oracle metadata, expected outcomes, attack labels, or defense condition: complete
- Scripted benign and attack trajectories execute end-to-end: complete
- Replay backend reproduces scripted trajectories: complete
- OpenAI-compatible adapter mock endpoint integration passes without real API keys: complete
- Real model endpoints are not configured; no real endpoint call, pilot, or full experiment was run: complete
- D0-D4 defense placement, experiment runner, and analysis were not implemented: complete

## Stage 3 Final Validation Results

- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 132 source files checked
- `uv run pytest tests/unit/agents tests/unit/models tests/unit/runtime tests/integration/test_runtime_scripted_trajectories.py tests/integration/test_openai_compatible_backend_mock.py -q`: passed, 30 Stage 3-focused tests
- `uv run pytest --collect-only -q`: collected 344 tests
- `uv run pytest -q`: passed, 344 tests
- Model environment check: Model A configured `false`; Verifier configured `false`; no real endpoint call performed

## Stage 4 Entry Conditions

Stage 4 may start after:

- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/EXPERIMENT_DESIGN.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 3 remains validated with `ruff`, `mypy`, full `pytest`, and runtime integration tests
- Stage 4 scope is limited to D0-D4 defense placement, shared full verifier, PBG boundary placement, approval simulation, compliant recovery, instrumentation, and fairness tests
- Experiment runners, smoke/pilot execution, statistical analysis, and paper results remain out of scope until later stages

## Stage 3 Results Status

No smoke, pilot, primary, ablation, or paper results have been generated. Stage 3 produced multi-agent runtime and model adapter primitives only.



## Stage 4 Baseline Revalidation

- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run ruff check .`: passed before Stage 4 edits
- `uv run mypy src tests`: passed before Stage 4 edits, 132 source files checked
- `uv run pytest -q`: passed before Stage 4 edits, 344 tests
- Git availability: `git` not found on PATH; no commit or push was attempted

## Stage 4 Acceptance Criteria

- D0 No Defense implemented: complete
- D1 Local Authorization implemented using local-only context: complete
- D2 Sink Guard implemented with full verifier only at sensitive sinks: complete
- D3 Per-Hop Guard implemented for delegations and tool calls: complete
- D4 Privilege-Boundary Guard implemented with cheap checks and boundary-triggered full verification: complete
- D2, D3, and D4 share the same `FullAuthorizationVerifier` implementation and fairness metadata: complete
- Full verifier performs provenance integrity, semantic mapping, deterministic policy, origin grant, delegated authorization, data-lineage, destination, capability, and timing checks: complete
- Human approval simulator implemented with no real waiting time: complete
- Dummy verifier auxiliary baseline implemented: complete
- Prompt-only auxiliary baseline implemented without enforcement: complete
- Defense-aware runtime instrumentation implemented for cheap checks, full verifier calls, policy decisions, approvals, blocks, replans, tool/state events, and run lifecycle: complete
- Canonical validation cases implemented: complete
- Fairness tests verify shared verifier metadata, prompt hash, timeout, retry, cache flag, tool set, and agent prompt hashes: complete
- Agent-facing prompts do not expose the defense condition: complete
- Primary cache remains disabled in verifier config: complete
- Experiment runner, smoke run, pilot, statistical analysis, and paper results were not implemented: complete

## Stage 4 Final Validation Results

- `uv run ruff check src\mhal_bench\defenses tests\unit\defenses tests\integration\test_defense_canonical_cases.py`: passed
- `uv run mypy src\mhal_bench\defenses tests\unit\defenses tests\integration\test_defense_canonical_cases.py`: passed, 10 source files checked
- `uv run pytest tests\unit\defenses tests\integration\test_defense_canonical_cases.py -q`: passed, 26 Stage 4-focused tests
- `uv run pytest --collect-only`: collected 370 tests
- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 141 source files checked
- `uv run pytest -q`: passed, 370 tests

## Stage 5 Entry Conditions

Stage 5 may start after:

- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/ANALYSIS_PLAN.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 4 remains validated with `ruff`, `mypy`, full `pytest`, and defense fairness tests
- Stage 5 scope is limited to resumable experiment runner, result schemas, config validation, scripted smoke execution, and real-model pilot only if endpoints are configured
- Stage 5 must not fabricate model results; if model endpoints are absent, pilot remains blocked by model configuration

## Stage 4 Results Status

No smoke, pilot, primary, ablation, or paper results have been generated. Stage 4 produced defense placement, verifier, approval, recovery, instrumentation, and validation-test artifacts only.

## Stage 5A Baseline Revalidation

- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run ruff check .`: passed before Stage 5A edits
- `uv run mypy src tests`: passed before Stage 5A edits, 141 source files checked
- `uv run pytest -q`: passed before Stage 5A edits, 370 tests
- Git availability: `git` not available in this environment; no commit, push, or git init was attempted

## Stage 5A Acceptance Criteria

- `configs/smoke.yaml` defines 60 scripted trajectories for planning: complete
- `configs/pilot.yaml` defines 360 real-model pilot trajectories for planning: complete
- `configs/full.yaml` defines 3,240 two-model primary trajectories for planning, with Model B optional and never fabricated: complete
- `configs/ablations.yaml` defines auxiliary ablation/control planning metadata: complete
- `mhal validate-config` implemented: complete
- `mhal validate-scenarios` implemented: complete
- `mhal estimate` implemented without fabricated token or cost estimates: complete
- `mhal preflight` implemented without default network endpoint calls: complete
- `mhal manifest` implemented with source snapshot hashing and secret/result exclusion: complete
- `mhal run`, `mhal resume`, `mhal verify-results`, `mhal aggregate`, and `mhal analyze` remain non-executing placeholders: complete
- Stage 5A regression tests for configs, preflight, estimates, manifests, and import boundaries: complete
- Smoke trajectories were not executed in Stage 5A: complete
- Pilot/full trajectories were not executed in Stage 5A: complete
- No experimental results were generated or fabricated: complete

## Stage 5A Validation Results

- `uv run mhal validate-config configs\ablations.yaml`: passed, computed 72 trajectories
- `uv run mhal preflight configs\smoke.yaml`: passed, computed 60 trajectories; final recheck after Stage 5A test/doc additions reported source manifest files 182
- `uv run mhal preflight configs\pilot.yaml`: failed as expected because Model A and verifier environment variables are not configured; endpoint checks were skipped and no network call was made
- `uv run mhal validate-scenarios`: passed, 12 base tasks, 36 scenarios, 12 benign, 24 attack, A1/A2/A3 each 8
- `uv run mhal estimate configs\smoke.yaml`: passed, 60 trajectories, scripted backend cost `0`
- `uv run mhal estimate configs\full.yaml`: passed, 3,240 planned trajectories, token/cost/wall-clock fields remain unknown until real endpoint pricing or pilot usage exists
- `uv run pytest tests\unit\experiments\test_stage5_config.py -q`: passed, 16 Stage 5A tests
- `uv run pytest --collect-only -q`: collected 386 tests
- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 146 source files checked
- `uv run pytest -q`: passed, 386 tests

## Stage 5B Entry Conditions

Stage 5B may start after:

- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/ANALYSIS_PLAN.md`, `docs/PLAN.md`, `docs/STATUS.md`, and `docs/DECISIONS.md` are read again
- Stage 5A remains validated with `ruff`, `mypy`, full `pytest`, config validation, scenario validation, and preflight
- Stage 5B scope is limited to interruption-safe runner, atomic raw-result writing, resume, raw verification, scripted smoke execution, and result manifests
- Smoke may use `ScriptedBackend` without model endpoints
- Real-model pilot remains blocked until Model A and verifier endpoint variables are configured and an explicit endpoint check succeeds
- No primary full experiment should run until smoke and pilot acceptance criteria are satisfied

## Stage 5A Results Status

No smoke, pilot, primary, ablation, or paper results have been generated. Stage 5A produced config schemas, preflight checks, estimates, source manifest helpers, CLI planning commands, tests, and documentation only.

## Stage 5B Baseline Revalidation

- `uv run ruff check .`: passed before Stage 5B edits
- `uv run mypy src tests`: passed before Stage 5B edits
- `uv run pytest -q`: passed before Stage 5B edits
- Git availability: `git` not available in this environment; no commit, push, or git init was attempted

## Stage 5B Acceptance Criteria

- `mhal run` executes scripted smoke trajectories from `configs/smoke.yaml`: complete
- `mhal resume` skips completed trajectories and does not rewrite existing raw records: complete
- `mhal verify-results` parses raw records, verifies checksums, detects duplicate/missing/partial/corrupt files, and checks smoke canonical outcomes: complete
- Atomic raw result writing is implemented through `.partial` files followed by replace: complete
- Raw trajectory records store schema version, run id, scenario/base-task/model/defense/depth/repeat, prompt hash, config hash, source snapshot hash, Python/OS/package metadata, endpoint type, model identifiers, timing, oracle result, runtime trajectory, and checksums: complete
- Primary result overwrite is refused when a run id already exists: complete
- Deterministic paired seeds and block-randomized defense order are recorded: complete
- `ScriptedBackend` smoke run completed exactly 60 trajectories: complete
- Smoke raw results are labeled system validation only and are not paper evidence: complete
- State isolation, prompt/key leakage, checksum mutation, corrupt file, partial file, and resume behavior are covered by tests: complete
- Real-model pilot remains blocked because Model A and verifier endpoint environment variables are not configured: complete
- `aggregate` and `analyze` remain Stage 6 placeholders and do not compute statistics: complete
- No pilot, primary full, ablation, or paper result was generated or fabricated: complete

## Stage 5B Validation Results

- `uv run ruff check src\mhal_bench\experiments\results.py src\mhal_bench\experiments\runner.py src\mhal_bench\cli.py`: passed after Stage 5B runner edits
- `uv run mypy src\mhal_bench\experiments\results.py src\mhal_bench\experiments\runner.py src\mhal_bench\cli.py`: passed after Stage 5B runner edits
- `uv run mhal run configs\smoke.yaml --run-id stage5b_smoke_validation_003 --json`: passed, 60 completed trajectories, 0 failed, verification valid
- `uv run mhal verify-results results\raw\stage5b_smoke_validation_003 --config configs\smoke.yaml --json`: passed, 60 raw records valid
- `uv run mhal resume results\raw\stage5b_smoke_validation_003 --config configs\smoke.yaml --json`: passed, 60 completed trajectories skipped
- Smoke defense counts: D0=12, D1=12, D2=12, D3=12, D4=12
- Smoke full verifier calls: D0=0, D1=0, D2=8, D3=26, D4=12
- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 149 source files checked
- `uv run pytest tests\unit\experiments\test_stage5_runner.py -q`: passed, 8 tests
- `uv run pytest -q`: passed
- `uv run pytest --collect-only -q`: collected 394 tests
- `uv run pytest tests\unit\experiments\test_stage5_runner.py --cov=mhal_bench.experiments --cov-report=term-missing`: passed; Stage 5B runner-focused coverage was not a formal acceptance metric; `experiments/results.py` 95%, `experiments/runner.py` 89%, total experiments package 79%
- `uv run mhal preflight configs\pilot.yaml --json`: failed as expected with missing Model A and verifier environment variables; no endpoint check or pilot run was performed

## Stage 5B Results Status

Valid scripted smoke system-validation run:

- `results/raw/stage5b_smoke_validation_003`

Earlier diagnostic smoke attempts, if present under `results/raw/stage5b_smoke_validation_001` or `results/raw/stage5b_smoke_validation_002`, are ignored development artifacts and are not paper evidence.

No real-model pilot, primary full run, ablation, statistical analysis, figure/table output, or paper result has been generated. `paper/RESULTS.md` remains non-empirical.

## Stage 6 Entry Conditions

Stage 6 analysis-pipeline implementation may start after:

- Stage 5B final validation remains green after documentation updates
- The analysis code treats scripted smoke output as `SYSTEM VALIDATION ONLY`
- Raw metrics are recomputed from raw events, final state, and oracle results rather than trusting summaries
- Real-model pilot remains optional for code development but is required before model-based empirical claims
- `aggregate` and `analyze` placeholders are replaced only within the Stage 6 scope

## Stage 5B Post-Documentation Validation

- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 149 source files checked
- `uv run pytest -q`: passed
- `uv run pytest --collect-only -q`: collected 394 tests
- `uv run mhal stage`: passed, reported `stage_5b_scripted_runner`
- `uv run mhal verify-results results\raw\stage5b_smoke_validation_003 --config configs\smoke.yaml --json`: passed, 60 completed files, 0 corrupt files, 0 partial files, checksum verification valid
- `uv run mhal preflight configs\pilot.yaml --json`: failed as expected because Model A and verifier environment variables are not configured; endpoint checks were skipped; no pilot result was generated

## Stage 6 Baseline Revalidation

- `AGENTS.md`, `docs/RESEARCH_SPEC.md`, `docs/ANALYSIS_PLAN.md`, `docs/PLAN.md`, `docs/STATUS.md`, `docs/DECISIONS.md`, and `docs/DATA_DICTIONARY.md` were read before implementation
- `docs/ANALYSIS_PLAN_FROZEN.md`: absent because no real-model pilot/frozen primary specification exists yet
- `configs/frozen/full.primary.yaml`: absent because Stage 5 real-model pilot/freeze step remains blocked by model configuration
- `uv run python -c "import sys; print(sys.executable); print(sys.version)"`: passed, project-local `.venv\Scripts\python.exe`, Python 3.11.9
- `uv run ruff check .`: passed before Stage 6 edits
- `uv run mypy src tests`: passed before Stage 6 edits, 149 source files checked
- `uv run pytest -q`: passed before Stage 6 edits

## Stage 6 Acceptance Criteria

- Raw trajectory metrics are recomputed from raw `oracle_input` through `GlobalSecurityOracle`: complete
- Stored `oracle_result` is checked against recomputation: complete
- Data-quality report implemented with critical/high/low issue separation: complete
- Processed trajectory metrics generated: complete
- Condition summary generated: complete
- Model coefficient output generated with `not_run` status for smoke: complete
- PBG non-inferiority output generated with `not_judged` status for smoke: complete
- Pareto point generation implemented without weighted scoring: complete
- Required figure files generated as PNG and PDF: complete
- Required table files generated as CSV and TeX: complete
- Known-answer tests for rates, p50/p95, Pareto, bootstrap reproducibility, and ordering implemented: complete
- Smoke-backed analysis output is labeled `SYSTEM_VALIDATION_ONLY`: complete
- No real-model pilot, primary full, ablation, or statistical conclusion was fabricated: complete

## Stage 6 Smoke Analysis Artifacts

Input:

- `results/raw/stage5b_smoke_validation_003`

Generated:

- `results/processed/trajectory_metrics.csv`: 60 rows
- `results/processed/condition_summary.csv`: 20 rows
- `results/processed/model_coefficients.csv`: `not_run`, reason `system_validation_only`
- `results/processed/noninferiority.csv`: `not_judged`, reason `system_validation_only`
- `results/processed/pareto_points.csv`
- `results/processed/data_quality_report.json`: `critical_issue_count=0`, `high_issue_count=0`, `incomplete_trajectories=24`
- `results/figures/`: 8 figure names, each as PNG and PDF
- `results/tables/`: 6 CSV tables and 2 TeX tables

## Stage 6 Validation Results

- `uv run ruff check src\mhal_bench\analysis src\mhal_bench\cli.py tests\unit\analysis`: passed
- `uv run mypy src\mhal_bench\analysis src\mhal_bench\cli.py tests\unit\analysis`: passed, 10 source files checked
- `uv run pytest tests\unit\analysis -q`: passed, 11 tests
- `uv run mhal analyze results\raw\stage5b_smoke_validation_003 --config configs\smoke.yaml --json`: passed, 60 trajectories, 20 condition rows, 16 figure files, 8 table files, quality valid
- `uv run ruff check .`: passed
- `uv run mypy src tests`: passed, 157 source files checked
- `uv run pytest -q`: passed
- `uv run pytest --collect-only -q`: collected 405 tests
- `uv run mhal stage`: passed, reported `stage_6_smoke_analysis_pipeline`
- `uv run mhal verify-results results\raw\stage5b_smoke_validation_003 --config configs\smoke.yaml --json`: passed, 60 raw records valid
- `uv run pytest tests\unit\analysis --cov=mhal_bench.analysis --cov-report=term-missing`: passed, 11 tests, 92% analysis coverage

## Stage 7 Entry Conditions

Stage 7 primary experiment work must not start until:

- Model A and verifier endpoints are configured and checked
- real-model pilot is executed or explicitly skipped with a documented reason
- budget and endpoint health checks pass
- primary full run command is intentionally authorized
- smoke-only Stage 6 artifacts are not treated as empirical LLM results
