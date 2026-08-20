#!/usr/bin/env bash
set -euo pipefail

RUN_DIR="${1:-results/raw/stage5b_smoke_validation_003}"

uv run mhal analyze "${RUN_DIR}" --config configs/smoke.yaml
