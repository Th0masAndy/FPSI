#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
# Check the instructions required by the historical dependencies.
cpu_flags=" $(awk -F: '/^flags[[:space:]]*:/ { print $2; exit }' /proc/cpuinfo) "
cpu_has() {
    local flag
    for flag in "$@"; do
        [[ $cpu_flags == *" $flag "* ]] || { echo OFF; return; }
    done
    echo ON
}
if [[ $(cpu_has avx2 aes pclmulqdq sse4_1) != ON ]]; then
    echo "FPSI requires an x86-64 CPU with AVX2, AES-NI, PCLMUL and SSE4.1." >&2
    exit 1
fi
# Keep this dependency set separate from newer installations.
deps="$PWD/thirdparty/sep02"
prefix="$deps/install"
mkdir -p "$deps/src"
common=(-DCMAKE_BUILD_TYPE=Release "-DCMAKE_INSTALL_PREFIX=$prefix"
        "-DCMAKE_PREFIX_PATH=$prefix" -DCMAKE_CXX_FLAGS=-march=native)

# secureJoin and its dependencies
[ -d "$deps/src/secure-join" ] || git clone https://github.com/ladnir/secure-join.git "$deps/src/secure-join"
git -C "$deps/src/secure-join" checkout 377ca63b9d8f4f6aede0d3a2e3d9078973a3ee10
cmake -S cmake/SecureJoin -B "$deps/build/secureJoin" "${common[@]}" \
    "-DFPSI_SECUREJOIN_SOURCE=$deps/src/secure-join" \
    -DFETCH_AUTO=ON -DSUDO_FETCH=OFF -DPARALLEL_FETCH=12 \
    "-DOC_THIRDPARTY_HINT=$prefix" "-DOC_THIRDPARTY_INSTALL_PREFIX=$prefix" \
    "-DOC_THIRDPARTY_CLONE_DIR=$deps/build/vendor" \
    -DMACORO_TESTS=OFF -DENABLE_BOOST=ON -DENABLE_SODIUM=ON -DSODIUM_MONTGOMERY=OFF \
    -DENABLE_CIRCUITS=ON -DENABLE_IKNP=ON -DENABLE_KOS=ON -DENABLE_MRR=ON -DENABLE_MRR_TWIST=OFF -DENABLE_SIMPLESTOT=OFF \
    -DENABLE_SILENTOT=ON -DENABLE_SILENT_VOLE=ON -DENABLE_SOFTSPOKEN_OT=ON \
    -DENABLE_BITPOLYMUL=OFF -DENABLE_SSE=ON -DENABLE_AVX=ON
cmake --build "$deps/build/secureJoin" -j 12 --target secureJoin libOTe_Tests tests_cryptoTools
cmake --install "$deps/build/secureJoin"

# volePSI
[ -d "$deps/src/volepsi" ] || git clone https://github.com/ladnir/volepsi.git "$deps/src/volepsi"
git -C "$deps/src/volepsi" checkout 59e06bca81a3287257522cd261bad71e37780642
cmake -S "$deps/src/volepsi" -B "$deps/build/volepsi" "${common[@]}" \
    -DFETCH_AUTO=ON -DFETCH_LIBOTE=OFF -DSUDO_FETCH=OFF -DPARALLEL_FETCH=12 \
    -DVOLE_PSI_ENABLE_BOOST=ON -DVOLE_PSI_ENABLE_BITPOLYMUL=OFF \
    -DVOLE_PSI_SODIUM_MONTGOMERY=OFF "-DVOLEPSI_THIRDPARTY_DIR=$prefix"
cmake --build "$deps/build/volepsi" -j 12 --target volePSI
cmake --install "$deps/build/volepsi"
cp "$deps/build/volepsi/volePSI/config.h" "$prefix/include/volePSI/config.h"

# BLAKE3
[ -d "$deps/src/BLAKE3" ] || git clone https://github.com/BLAKE3-team/BLAKE3.git "$deps/src/BLAKE3"
git -C "$deps/src/BLAKE3" checkout c7f0d216e6fc834b742456b39546c9835baa1277
cmake -S "$deps/src/BLAKE3/c" -B "$deps/build/blake3" "${common[@]}" -DBLAKE3_TESTING=OFF
cmake --build "$deps/build/blake3" -j 12 --target install

# FPSI
cmake --fresh -S . -B build "${common[@]}" "-DFPSI_DEPENDENCY_PREFIX=$prefix"
cmake --build build -j 12 --target fpsi
