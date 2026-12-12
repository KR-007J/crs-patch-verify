#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${ROOT_DIR}:${PYTHONPATH:-}"

PYTHON_BIN="${PYTHON_BIN:-python3}"
PYTEST_BIN="${PYTEST_BIN:-pytest}"

case "${1:-}" in
  --self-test)
    if command -v "${PYTEST_BIN}" >/dev/null 2>&1 || [ -x "${PYTEST_BIN}" ]; then
      exec "${PYTEST_BIN}" "${ROOT_DIR}/tests" -v
    fi
    exec "${PYTHON_BIN}" -m pytest "${ROOT_DIR}/tests" -v
    ;;
  --benchmark)
    exec "${PYTHON_BIN}" "${ROOT_DIR}/benchmarks/run_experiment.py"
    ;;
  *)
    exec "${PYTHON_BIN}" -m crs_patch_verify.libcrs_driver "$@"
    ;;
esac
