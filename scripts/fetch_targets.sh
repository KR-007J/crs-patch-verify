#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR_DIR="${ROOT_DIR}/vendor"
mkdir -p "${VENDOR_DIR}"

if [ ! -d "${VENDOR_DIR}/zlib" ]; then
  git clone --depth 1 --branch v1.2.12 https://github.com/madler/zlib.git "${VENDOR_DIR}/zlib"
fi

if [ ! -d "${VENDOR_DIR}/lz4" ]; then
  git clone --depth 1 --branch v1.9.3 https://github.com/lz4/lz4.git "${VENDOR_DIR}/lz4"
fi

if [ ! -d "${VENDOR_DIR}/cjson" ]; then
  git clone --depth 1 --branch v1.7.17 https://github.com/DaveGamble/cJSON.git "${VENDOR_DIR}/cjson"
fi

echo "All upstream vulnerable targets ready in ${VENDOR_DIR}"
