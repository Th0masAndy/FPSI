#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
# Enable optional instructions only when the local CPU supports them.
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
avx512=$(cpu_has avx512f avx512vl avx512bw avx512dq)
vaes=$(cpu_has avx2 vaes)
ifma=$(cpu_has avx512f avx512vl avx512bw avx512dq avx512ifma)
echo "CPU: AVX512=$avx512 VAES=$vaes IFMA=$ifma"

prefix="$PWD/thirdparty/install"
mkdir -p thirdparty/src
common=(-DCMAKE_BUILD_TYPE=Release "-DCMAKE_INSTALL_PREFIX=$prefix"
        "-DCMAKE_PREFIX_PATH=$prefix" -DCMAKE_CXX_FLAGS=-march=native)

# secureJoin and its dependencies
[ -d thirdparty/src/secure-join ] || git clone https://github.com/ladnir/secure-join.git thirdparty/src/secure-join
git -C thirdparty/src/secure-join checkout 06b60f80aebfde98124fd45ff65ece54b5c1afe4
cmake -S cmake/SecureJoin -B thirdparty/build/secureJoin "${common[@]}" \
    "-DFPSI_SECUREJOIN_SOURCE=$PWD/thirdparty/src/secure-join" \
    -DFETCH_AUTO=ON -DSUDO_FETCH=OFF -DPARALLEL_FETCH=12 \
    "-DOC_THIRDPARTY_HINT=$prefix" "-DOC_THIRDPARTY_INSTALL_PREFIX=$prefix" \
    "-DOC_THIRDPARTY_CLONE_DIR=$PWD/thirdparty/build/vendor" \
    -DCOPROTO_GIT_TAG=4f570d9992690146a6da2cc229b15a30ac433ece \
    -DMACORO_TESTS=OFF -DENABLE_BOOST=ON -DENABLE_SODIUM=ON -DSODIUM_MONTGOMERY=OFF \
    -DENABLE_CIRCUITS=ON -DENABLE_IKNP=ON -DENABLE_KOS=ON -DENABLE_SIMPLESTOT=ON \
    -DENABLE_SILENTOT=ON -DENABLE_SILENT_VOLE=ON -DENABLE_SOFTSPOKEN_OT=ON \
    -DENABLE_LOGVOLE=OFF -DENABLE_BITPOLYMUL=OFF -DENABLE_SPIN=ON \
    -DENABLE_AVX2=ON "-DENABLE_AVX512=$avx512" "-DENABLE_VAES=$vaes" \
    "-DENABLE_EDWARDS25519_IFMA=$ifma"
cmake --build thirdparty/build/secureJoin -j 12 --target secureJoin libOTe_Tests tests_cryptoTools
cmake --install thirdparty/build/secureJoin

# volePSI
[ -d thirdparty/src/volepsi ] || git clone https://github.com/ladnir/volepsi.git thirdparty/src/volepsi
git -C thirdparty/src/volepsi checkout 1ecfe796c661085f21d37c7945bba11e9f54e04d
cmake -S thirdparty/src/volepsi -B thirdparty/build/volepsi "${common[@]}" \
    -DFETCH_AUTO=ON -DFETCH_LIBOTE=OFF -DSUDO_FETCH=OFF -DPARALLEL_FETCH=12 \
    -DVOLE_PSI_ENABLE_BOOST=ON -DVOLE_PSI_ENABLE_BITPOLYMUL=OFF \
    -DVOLE_PSI_SODIUM_MONTGOMERY=OFF "-DVOLEPSI_THIRDPARTY_DIR=$prefix"
cmake --build thirdparty/build/volepsi -j 12 --target volePSI
cmake --install thirdparty/build/volepsi

# BLAKE3
[ -d thirdparty/src/BLAKE3 ] || git clone https://github.com/BLAKE3-team/BLAKE3.git thirdparty/src/BLAKE3
git -C thirdparty/src/BLAKE3 checkout c7f0d216e6fc834b742456b39546c9835baa1277
cmake -S thirdparty/src/BLAKE3/c -B thirdparty/build/blake3 "${common[@]}" -DBLAKE3_TESTING=OFF
cmake --build thirdparty/build/blake3 -j 12 --target install

# FPSI
cmake -S . -B build "${common[@]}"
cmake --build build -j 12 --target fpsi
