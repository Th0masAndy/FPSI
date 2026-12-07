#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/TwoChooseOne/ConfigureCode.h>

namespace fpsi {

// Pool the seed OTs for all chunks into one OT extension. Each chunk consumes
// disjoint seed OTs and expands fresh random OTs; only the output low bits are
// retained. Expansion buffers stay bounded by batchSize.
inline constexpr oc::u64 silentOtBatchSize = oc::u64(1) << 20;

void randomOtSendBits(oc::u64 count, oc::BitVector &zero, oc::BitVector &one,
    oc::PRNG &prng, coproto::Socket &socket, oc::MultType multType,
    oc::u32 numThreads = 1, oc::u64 batchSize = silentOtBatchSize);

void randomOtReceiveBits(oc::u64 count, oc::BitVector &choices, oc::BitVector &messages,
    oc::PRNG &prng, coproto::Socket &socket, oc::MultType multType,
    oc::u32 numThreads = 1, oc::u64 batchSize = silentOtBatchSize);

} // namespace fpsi
