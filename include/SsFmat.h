#pragma once

#include "OffsetFilter.h"
#include "Util.h"

namespace fpsi {

// Candidate-owner metadata; it is never sent to the unique-cell party. The
// senderIndices refer to the candidate owner's points (the receiver when
// roles are reversed). Default order is pointIndex * 2^dimension + neighbor.
// A caller may reorder
// both arrays together (e.g. by cell for SP) before constructing the sender.
struct SsFmatCandidates {
    PointSet cells;
    std::vector<oc::u64> senderIndices;
};

SsFmatCandidates makeSsFmatCandidates(const FpsiConfig &config, const PointSet &sendSet);

// Group equal cells contiguously, keeping cells and senderIndices aligned.
// Groups follow first appearance; no ordering between different cells is needed.
// Expected O(M * dimension) time and O(M * dimension) extra storage.
void groupSsFmatCandidates(SsFmatCandidates &candidates);

// ssFMat (secret-shared Fuzzy Matching) outputs candidate-wise XOR shares:
// receiverShare[i] XOR senderShare[i] is one exactly when candidate i contains
// a receiver point within delta of its sender point. Receiver cells must be
// unique. No candidate match bits are opened here. Each party uses only its
// own point set; both parties agree on config and use one socket endpoint.
// These class names describe receiver-sided roles. For sender-sided unique
// cells, the actual receiver uses SsFmatSender and the actual sender uses
// SsFmatReceiver. Optional offsetShares retain the packed XOR shares of the
// unique-cell point's offsets for subsequent conditional element transfer.
class SsFmatSender {
public:
    SsFmatSender(const FpsiConfig &config, const PointSet &sendSet, SsFmatCandidates candidates);
    void run(oc::BitVector &matchShares, coproto::Socket &socket,
        std::vector<oc::block> *offsetShares = nullptr);
    const SsFmatCandidates &candidates() const { return mCandidates; }

private:
    OffsetFilter mFilter;
    SsFmatCandidates mCandidates;
    oc::u64 mTagBits;
    oc::u64 mNumKeyValues;
    std::vector<oc::block> mQueryKeys;
    std::vector<oc::u64> mThresholds;
    std::vector<oc::u8> mFlip;
};

class SsFmatReceiver {
public:
    SsFmatReceiver(const FpsiConfig &config, const PointSet &recvSet);
    void run(oc::BitVector &matchShares, coproto::Socket &socket,
        std::vector<oc::block> *offsetShares = nullptr);

private:
    OffsetFilter mFilter;
    oc::u64 mTagBits;
    oc::u64 mQueryCount;
    std::vector<oc::block> mKeys;
    std::vector<oc::block> mValues;
};

} // namespace fpsi
