#!/usr/bin/env bash
set -euo pipefail

uv sync --dev --python 3.11
uv run ruff check .
uv run mypy src tests
uv run pytest
uv run mhal verify-results results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
uv run mhal analyze results/raw/stage5b_smoke_validation_003 --config configs/smoke.yaml
echo "Full real-model artifact reproduction remains a Stage 8 task after pilot/full results exist."
