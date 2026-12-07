#pragma once

#include "SsFmat.h"

namespace fpsi {

// SP postprocessing consumes ssFMat shares in cell-grouped candidate order.
// Only the sender holds the cell identifiers and group boundaries.
class SpSender {
public:
    explicit SpSender(const SsFmatCandidates &candidates);
    void run(const oc::BitVector &matchShares, coproto::Socket &socket) const;

private:
    oc::BitVector mSameCell;
    std::vector<oc::block> mTags;
};

class SpReceiver {
public:
    SpReceiver(const FpsiConfig &config, const PointSet &recvSet);
    // Receiver-local indices, once per matching receiver point. Candidate
    // match bits, group boundaries and the sender's permutation stay secret.
    void run(const oc::BitVector &matchShares, std::vector<oc::u64> &matches,
        coproto::Socket &socket) const;

private:
    oc::u64 mCandidateCount;
    std::vector<oc::block> mTags;
};

} // namespace fpsi
