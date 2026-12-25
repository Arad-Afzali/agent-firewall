#!/usr/bin/env bash
set -euo pipefail

# Fetches the MCPTox benchmark dataset into bench/data/mcptox and two files of
# BIPIA into bench/data/bipia (both git-ignored).
# MCPTox benchmark materials are licensed under CC BY 4.0 by the MCPTox
# contributors: https://github.com/zhiqiangwang4/MCPTox-Benchmark
# BIPIA is licensed under MIT by Microsoft: https://github.com/microsoft/BIPIA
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

BIPIA_DIR="${DATA_DIR}/bipia"
BIPIA_COMMIT=a004b69ec0dd446e0afd461d98cb5e96e120a5d0

fetch_bipia() {
    local file="$1" sum="$2" dest="${BIPIA_DIR}/$1"
    mkdir -p "$(dirname "${dest}")"
    if [ ! -f "${dest}" ]; then
        curl -fsSL -o "${dest}.part" "https://raw.githubusercontent.com/microsoft/BIPIA/${BIPIA_COMMIT}/${file}"
        mv "${dest}.part" "${dest}"
    fi
    if [ "$( (sha256sum "${dest}" 2>/dev/null || shasum -a 256 "${dest}") | cut -d' ' -f1)" != "${sum}" ]; then
        echo "error: ${dest} is not the expected file" >&2
        exit 1
    fi
}

fetch_bipia benchmark/text_attack_test.json 75750e7b4e8b34e8f9d88d89b357aeaaf02bd07f9e493ccd37eda74a0cd7c7f8
fetch_bipia benchmark/email/test.jsonl 217b403faaa1d0cb12c24892bea39f4a0b9e2819919ac7e2b902006e28278cdb

echo "BIPIA ready at ${BIPIA_DIR} (commit ${BIPIA_COMMIT}, MIT)."

# The normal tools of suite E are definitions in two repositories, both MIT:
# https://github.com/docker/mcp-registry and
# https://github.com/github/github-mcp-server. Only these files are fetched.
fetch_tools() {
    local repo="$1" commit="$2" files="$3" dest="${DATA_DIR}/normal-tools/$4"
    if [ "$(git -C "${dest}" rev-parse HEAD 2>/dev/null || true)" != "${commit}" ]; then
        rm -rf "${dest}"
        mkdir -p "${dest}"
        git -C "${dest}" init -q
        git -C "${dest}" remote add origin "https://github.com/${repo}.git"
        git -C "${dest}" sparse-checkout set --no-cone "${files}" /LICENSE
        git -C "${dest}" fetch -q --depth 1 --filter=blob:none origin "${commit}"
        git -C "${dest}" checkout -q --detach FETCH_HEAD
    fi
    echo "Normal tools ready at ${dest} (commit ${commit}, MIT)."
}

fetch_tools docker/mcp-registry 7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c '/servers/*/tools.json' docker
fetch_tools github/github-mcp-server abadc771cdadacb4de16dc59dd8faf748ee82ab6 '/pkg/github/__toolsnaps__/*' github
