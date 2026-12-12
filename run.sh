#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${ROOT_DIR}:${PYTHONPATH:-}"

PYTHON_BIN="python3"
PYTEST_BIN="pytest"
if [ -x "/home/krish/lfx-prep/oss-crs/.venv/bin/python" ] && ! command -v pytest >/dev/null 2>&1; then
  PYTHON_BIN="/home/krish/lfx-prep/oss-crs/.venv/bin/python"
  PYTEST_BIN="/home/krish/lfx-prep/oss-crs/.venv/bin/pytest"
fi

case "${1:-}" in
  --self-test)
    exec "${PYTEST_BIN}" "${ROOT_DIR}/tests" -v
    ;;
  --benchmark)
    exec "${PYTHON_BIN}" "${ROOT_DIR}/benchmarks/run_experiment.py"
    ;;
  *)
    exec "${PYTHON_BIN}" -m crs_patch_verify.libcrs_driver "$@"
    ;;
esac
