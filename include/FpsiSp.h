#pragma once

#include "SsFmat.h"

namespace fpsi {

// Receiver-sided SP consumes cell-grouped candidates known only to the sender.
// Sender-sided SP consumes fixed receiver-point groups and opens only their OR.
class SpSender {
public:
    explicit SpSender(const SsFmatCandidates &candidates);
    // Sender-sided unique cells: the sender needs no receiver candidate metadata.
    explicit SpSender(const FpsiConfig &config);
    void run(const oc::BitVector &matchShares, coproto::Socket &socket) const;

private:
    oc::u64 mCandidateCount = 0;
    oc::u64 mGroupSize = 0;
    oc::BitVector mSameCell;
    std::vector<oc::block> mTags;
};

class SpReceiver {
public:
    SpReceiver(const FpsiConfig &config, const PointSet &recvSet, bool senderSided = false);
    // Receiver-local indices, once per matching receiver point. Candidate
    // match bits, group boundaries and the sender's permutation stay secret.
    void run(const oc::BitVector &matchShares, std::vector<oc::u64> &matches,
        coproto::Socket &socket) const;

private:
    oc::u64 mCandidateCount;
    oc::u64 mGroupSize = 0;
    std::vector<oc::block> mTags;
};

} // namespace fpsi
