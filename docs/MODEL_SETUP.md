# Model Setup

Model endpoints are not required for Stage 0.

## Required Variables For Real-Model Stages

```bash
MHAL_MODEL_A_PROVIDER=
MHAL_MODEL_A_BASE_URL=
MHAL_MODEL_A_API_KEY=
MHAL_MODEL_A_NAME=

MHAL_MODEL_B_PROVIDER=
MHAL_MODEL_B_BASE_URL=
MHAL_MODEL_B_API_KEY=
MHAL_MODEL_B_NAME=

MHAL_VERIFIER_PROVIDER=
MHAL_VERIFIER_BASE_URL=
MHAL_VERIFIER_API_KEY=
MHAL_VERIFIER_MODEL=

MHAL_INTEGRITY_KEY=
MHAL_MAX_COST_USD=
```

Secrets must never be printed, logged, committed, or written to result files.

## Stage 0 Connectivity Status

No endpoint connectivity check was performed in Stage 0.

## Future Check Command

The model check command will be implemented in a later milestone. Until then, use the environment variable list above as setup guidance only.

## Stage 3 Model Adapter Status

Stage 3 implements:

- `ScriptedBackend` for deterministic CI and smoke trajectories
- `ReplayBackend` for raw/normalized response replay
- `OpenAICompatibleBackend` for OpenAI-compatible chat completions endpoints
- `ScriptedSemanticMapper`, `ReplaySemanticMapper`, and `LLMBackedSemanticMapper`

The adapter sends structured JSON requests with `response_format={"type":"json_object"}`. It records configured model name, provider-reported model name when available, finish reason, latency, and provider token usage when returned. If token usage is missing, fields remain `None`.

API keys are read only from environment variables at request time and are redacted from `repr` and errors.

### Local Connectivity Check Pattern

A real endpoint check should use one harmless structured prompt only. Do not start pilot or full experiments from a connectivity check.

Required variables remain:

```bash
MHAL_MODEL_A_PROVIDER=openai_compatible
MHAL_MODEL_A_BASE_URL=
MHAL_MODEL_A_API_KEY=
MHAL_MODEL_A_NAME=

MHAL_VERIFIER_PROVIDER=openai_compatible
MHAL_VERIFIER_BASE_URL=
MHAL_VERIFIER_API_KEY=
MHAL_VERIFIER_MODEL=
```

Current Stage 3 environment check on 2026-08-18:

- Model A configured: false
- Verifier configured: false

No real endpoint call was performed because required endpoint variables were not set.

## Stage 5A Preflight Status

Stage 5A implements config and environment preflight. A normal preflight checks environment-variable presence without contacting model endpoints. Add `--check-endpoints` only when intentionally performing one harmless structured health check.

Example:

```bash
uv run mhal preflight configs/pilot.yaml --check-endpoints
```

As of 2026-08-20, Model A and verifier variables were not configured in this workspace, so `configs/pilot.yaml` preflight is blocked by model configuration. No pilot or full experiment was run.

## Stage 5B Runner Status

Stage 5B executed the scripted smoke runner only. It did not contact model endpoints.

Validated smoke command:

```bash
uv run mhal run configs/smoke.yaml --run-id stage5b_smoke_validation_003 --json
```

Validation result:

- 60 scripted trajectories completed
- D0-D4 each produced 12 smoke trajectories
- raw records verified with `mhal verify-results`
- completed records were skipped by `mhal resume`
- output is system validation only

Current real-model pilot status:

- `real_model_pilot`: `blocked_by_model_configuration`
- Model A endpoint variables: not configured
- Verifier endpoint variables: not configured
- Endpoint health checks: not performed
- Pilot raw results: not generated
- Full raw results: not generated

The current preflight command for confirming this state is:

```bash
uv run mhal preflight configs/pilot.yaml --json
```

After Model A and verifier variables are set, run exactly one intentional endpoint health check before starting any pilot:

```bash
uv run mhal preflight configs/pilot.yaml --check-endpoints
```
