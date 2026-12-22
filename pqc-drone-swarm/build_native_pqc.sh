#!/usr/bin/env bash
set -euo pipefail

# Builds a minimal shared library of liboqs (Falcon-512 + ML-DSA-44)
# for native C-vs-C baseline benchmarking alongside C/OpenSSL baselines.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_ROOT="${REPO_ROOT}/build"
SRC_DIR="${BUILD_ROOT}/liboqs-src"
BUILD_DIR="${BUILD_ROOT}/liboqs-build"
TARGET_DIR="${SCRIPT_DIR}/src/pqc_swarm/crypto"

mkdir -p "${BUILD_ROOT}"

if [ ! -d "${SRC_DIR}" ]; then
    echo "[*] Cloning liboqs minimal source..."
    git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git "${SRC_DIR}"
fi

echo "[*] Configuring minimal liboqs (Falcon-512 + ML-DSA-44)..."
cmake -S "${SRC_DIR}" -B "${BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON \
    -DOQS_USE_OPENSSL=OFF \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_MINIMAL_BUILD="SIG_falcon_512;SIG_ml_dsa_44"

echo "[*] Building liboqs.so..."
cmake --build "${BUILD_DIR}" -j"$(nproc)"

echo "[*] Installing liboqs.so* into ${TARGET_DIR}..."
cp -a "${BUILD_DIR}/lib/liboqs.so"* "${TARGET_DIR}/"
echo "[+] Native PQC backend ready:"
ls -lh "${TARGET_DIR}/liboqs.so"*
