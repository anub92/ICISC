#!/usr/bin/env bash
set -euo pipefail

set +e
uv run mhal preflight configs/pilot.yaml
PREFLIGHT_STATUS=$?
set -e

cat <<'EOF'
Pilot trajectory execution requires configured Model A and verifier endpoints.
Run this only when you intentionally want a harmless endpoint health check:

  uv run mhal preflight configs/pilot.yaml --check-endpoints
EOF

exit "${PREFLIGHT_STATUS}"
