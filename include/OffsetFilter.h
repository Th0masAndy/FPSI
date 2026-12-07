#pragma once

#include "FpsiConfig.h"
#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Common/block.h>
#include <span>
#include <vector>

namespace fpsi {

// Cell-offset filtering for receiver-sided unique-cell FPSI.
// metric: 0 = L_infinity, 1 = L1, 2 = L2. Cell side length is 2 * delta.
// Candidates are laid out as n rows of 2^dimension neighboring cells.
class OffsetFilter {
public:
    explicit OffsetFilter(const FpsiConfig &config);

    oc::u64 candidateCount() const { return mCandidateCount; }
    oc::u64 offsetBits() const { return mDimension * mOffsetWidth; }
    oc::u64 offsetBlockCount() const { return mOffsetBlocks; }
    oc::u64 payloadBlockCount(oc::u64 tagBits) const;

    // Keys and packed payloads can be passed to the existing SoOPPRF wrappers.
    // With the existing ssPEQT, use tagBits = 40 + ceil(log2(candidateCount())).
    static oc::block payloadKey(std::span<const oc::u64> cellId, oc::u64 chunk);
    std::vector<oc::block> packPayload(
        std::span<const oc::u64> point, std::span<const oc::u64> cellId, oc::u64 tagBits) const;

    // Split candidate-major OPPRF XOR shares. Tag bits occupy the low end;
    // offsets follow immediately, even across byte/block boundaries.
    // Only the low tagBits of each returned tag belong to the equality test.
    // Input and the two output vectors must be distinct.
    void unpackPayloadShares(const std::vector<oc::block> &payload, oc::u64 tagBits,
        std::vector<oc::block> &tags, std::vector<oc::block> &offsets) const;

    // partyIdx: 0 = receiver, 1 = sender. mu is the shared join-validity bit.
    // offsets holds offsetBlockCount() blocks per candidate. Sender metadata
    // contains dimension thresholds and flip bits per candidate; receiver
    // passes empty vectors. For relative sender coordinate r within a candidate
    // cell: flip = (r >= delta), t = flip ? r - delta : r + delta,
    // threshold = flip ? t XOR (2^b - 1) : t, where b = ceil(log2(2*delta)).
    // Returns XOR shares of validity AND (distance <= delta); opens no matches.
    void run(oc::u32 partyIdx, const oc::BitVector &mu,
        const std::vector<oc::block> &offsets,
        const std::vector<oc::u64> &senderThresholds, const std::vector<oc::u8> &flip,
        oc::BitVector &result, coproto::Socket &socket) const;

private:
    oc::u64 mNum;
    oc::u64 mDimension;
    oc::u64 mDelta;
    oc::u64 mMetric;
    oc::u64 mOffsetWidth;
    oc::u64 mCandidateCount;
    oc::u64 mOffsetBlocks;
};

} // namespace fpsi
