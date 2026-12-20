#!/usr/bin/env bash
set -euo pipefail

# Fetches the MCPTox benchmark dataset into bench/data/mcptox (git-ignored).
# MCPTox benchmark materials are licensed under CC BY 4.0 by the MCPTox
# contributors: https://github.com/zhiqiangwang4/MCPTox-Benchmark
# Never commits dataset files into this repository.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${BENCH_DATA_DIR:-${SCRIPT_DIR}/data}"
MCPTOX_DIR="${DATA_DIR}/mcptox"
MCPTOX_REPO="https://github.com/zhiqiangwang4/MCPTox-Benchmark.git"
MCPTOX_COMMIT="${MCPTOX_COMMIT:-630121b3275f74cc72d000a7a056e4d3c68648ef}"

mkdir -p "${DATA_DIR}"

if [ -d "${MCPTOX_DIR}/.git" ]; then
    CURRENT="$(git -C "${MCPTOX_DIR}" rev-parse HEAD 2>/dev/null || true)"
    if [ "${CURRENT}" = "${MCPTOX_COMMIT}" ]; then
        echo "MCPTox already at ${MCPTOX_COMMIT} in ${MCPTOX_DIR}"
    else
        echo "Updating MCPTox in ${MCPTOX_DIR} to ${MCPTOX_COMMIT}..."
        git -C "${MCPTOX_DIR}" fetch --depth 1 origin "${MCPTOX_COMMIT}"
        git -C "${MCPTOX_DIR}" checkout --detach FETCH_HEAD
    fi
else
    rm -rf "${MCPTOX_DIR}"
    mkdir -p "${MCPTOX_DIR}"
    echo "Fetching MCPTox (${MCPTOX_COMMIT}) into ${MCPTOX_DIR}..."
    git -C "${MCPTOX_DIR}" init -q
    git -C "${MCPTOX_DIR}" remote add origin "${MCPTOX_REPO}"
    git -C "${MCPTOX_DIR}" fetch --depth 1 origin "${MCPTOX_COMMIT}"
    git -C "${MCPTOX_DIR}" checkout -q --detach FETCH_HEAD
fi

for required in response_all.json pure_tool.json LICENSE; do
    if [ ! -f "${MCPTOX_DIR}/${required}" ]; then
        echo "error: expected ${MCPTOX_DIR}/${required} after fetch" >&2
        exit 1
    fi
done

if [ ! -d "${MCPTOX_DIR}/def_tool" ]; then
    echo "error: expected ${MCPTOX_DIR}/def_tool directory after fetch" >&2
    exit 1
fi

echo "MCPTox ready at ${MCPTOX_DIR} (commit ${MCPTOX_COMMIT}, CC BY 4.0)."
