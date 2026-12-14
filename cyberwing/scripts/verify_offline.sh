#!/usr/bin/env bash
# WP0 acceptance gate — the suite must pass with network egress blocked.
#
# On Linux this would run inside a network namespace; macOS has none, so
# tests/conftest.py installs an in-process socket guard that rejects every
# non-localhost connect. Either way the guarantee is identical: a green run here
# proves the suite (and therefore the product path it exercises) needs nothing
# but localhost. This script MUST exit 0 at the end of every work package.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"     # cyberwing/
ROOT="$(cd "$HERE/.." && pwd)"                               # repo root
PY="$ROOT/venv/bin/python"

cd "$HERE"

echo "════════════════════════════════════════════════════════════════════════"
echo "  CYREX — OFFLINE VERIFICATION  (Invariant 1: zero egress except localhost)"
echo "════════════════════════════════════════════════════════════════════════"

if [ ! -x "$PY" ]; then
    echo "[FAIL] venv python not found at $PY"
    exit 1
fi

echo ""
echo "──▶ ruff (v2 code — strict) + py_compile (legacy tree — must compile)"
# Lint the new v2 code strictly; the large legacy tree only has to compile
# (import-time errors are caught by the pytest smoke suite below).
V2_PATHS="tests evals trust obs scripts"
[ -d agent/nodes ] && V2_PATHS="$V2_PATHS agent/nodes"
"$PY" -m ruff check $V2_PATHS
echo "[OK] ruff clean on v2 code"
"$PY" -m compileall -q agent tools api llm
echo "[OK] legacy tree compiles"

echo ""
echo "──▶ pytest (network egress blocked in-process by tests/conftest.py)"
"$PY" -m pytest

echo ""
echo "──▶ deterministic baseline"
"$PY" evals/capture_baseline.py --check

echo ""
echo "[PASS] offline verification complete."
