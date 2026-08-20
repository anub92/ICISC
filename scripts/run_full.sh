#!/usr/bin/env bash
set -euo pipefail

set +e
uv run mhal preflight configs/full.yaml
PREFLIGHT_STATUS=$?
set -e

cat <<'EOF'
Primary full execution is not started by this helper.
Before a full run, complete smoke verification, model endpoint checks, budget checks, and defense fairness checks.
EOF

exit "${PREFLIGHT_STATUS}"
