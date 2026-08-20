#!/usr/bin/env bash
set -euo pipefail

RUN_ID="${1:-smoke_$(date -u +%Y%m%dT%H%M%SZ)}"

uv run mhal run configs/smoke.yaml --run-id "${RUN_ID}"
uv run mhal verify-results "results/raw/${RUN_ID}" --config configs/smoke.yaml
