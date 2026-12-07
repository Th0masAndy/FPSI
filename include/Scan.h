#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Common/Defines.h>

namespace fpsi {

// OR consecutive groups of a public, fixed size using a balanced GMW tree.
// Input and output are XOR shares; no match bits are opened. All groups are
// evaluated in one batch. Used by receiver-sided CA and sender-sided SP.
void orGroups(oc::u32 partyIdx, const oc::BitVector &inputShare,
    oc::u64 groupSize, oc::BitVector &outputShare, coproto::Socket &socket,
    oc::u32 numThreads = 1);

// Private grouped OR for the grouped candidate table.
//
// matchShare is an XOR share of the candidate-wise fuzzy-membership bits.
// sameShare is an XOR share of the public-to-one-party bit indicating that
// candidate i has the same cell identifier as candidate i - 1.  The party
// that knows the grouped cell identifiers supplies these bits and the other
// party supplies all-zero shares.
//
// The reconstructed output contains the OR of all match bits at the first
// position of each group and zero at every other position. A reverse
// segmented parallel-prefix scan gives logarithmic online depth. XOR and NOT
// are local. Random OTs are expanded in batches of at most 2^20, with their
// seed OTs pooled into one extension per direction. They generate fresh Boolean
// Beaver triples; each online AND layer opens both masks in one simultaneous
// exchange. Preprocessing is included in this call.
void groupedOr(
    oc::u32 partyIdx,
    const oc::BitVector &matchShare,
    const oc::BitVector &sameShare,
    oc::BitVector &outputShare,
    coproto::Socket &socket,
    oc::u32 numThreads = 1);

} // namespace fpsi
