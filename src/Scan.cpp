#include "Scan.h"
#include "BatchedRot.h"
#include <algorithm>
#include <cryptoTools/Circuit/BetaLibrary.h>
#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <limits>
#include <stdexcept>
#include <tuple>
#include <vector>
#include <volePSI/GMW/Gmw.h>

namespace fpsi {

void orGroups(oc::u32 partyIdx, const oc::BitVector &inputShare,
    oc::u64 groupSize, oc::BitVector &outputShare, coproto::Socket &socket,
    oc::u32 numThreads)
{
    using namespace oc;
    if (partyIdx > 1 || !groupSize || inputShare.size() % groupSize || !numThreads) {
        throw std::invalid_argument("fixed-group OR requires a valid party, group size and thread count");
    }
    if (inputShare.size() == 0 || groupSize == 1) {
        outputShare = inputShare;
        return;
    }
    const u64 count = inputShare.size() / groupSize;
    if (groupSize > std::numeric_limits<u32>::max() / 2
        || count > std::numeric_limits<u32>::max()) {
        throw std::length_error("fixed-group OR exceeds the GMW circuit or row limit");
    }
    Matrix<u8> input(count, (groupSize + 7) / 8, AllocType::Zeroed);
    for (u64 i = 0; i < count; ++i) {
        for (u64 z = 0; z < groupSize; ++z) {
            input(i, z / 8) |= u8(inputShare[i * groupSize + z]) << (z % 8);
        }
    }
    BetaCircuit circuit;
    BetaBundle wires(groupSize), output(1);
    circuit.addInputBundle(wires);
    circuit.addOutputBundle(output);
    std::vector<BetaWire> level(wires.begin(), wires.end());
    while (level.size() > 1) {
        std::vector<BetaWire> next;
        next.reserve((level.size() + 1) / 2);
        for (u64 i = 0; i < level.size(); i += 2) {
            if (i + 1 == level.size()) {
                next.push_back(level[i]);
            } else {
                BetaWire wire;
                circuit.addTempWire(wire);
                circuit.addGate(level[i], level[i + 1], GateType::Or, wire);
                next.push_back(wire);
            }
        }
        level = std::move(next);
    }
    circuit.addCopy(level.front(), output.front());
    circuit.levelByAndDepth();
    PRNG prng(sysRandomSeed());
    volePSI::Gmw gmw;
    gmw.init(count, circuit, numThreads, partyIdx, prng.get());
    gmw.setInput(0, input);
    coproto::sync_wait(gmw.run(socket));
    Matrix<u8> result(count, 1);
    gmw.getOutput(0, result);
    outputShare.resize(count);
    for (u64 i = 0; i < count; ++i) outputShare[i] = result(i, 0) & 1;
}

namespace {

    using oc::BitVector;
    using oc::PRNG;
    using oc::sysRandomSeed;
    using oc::u32;
    using oc::u64;

    constexpr u64 defaultSilentOtBatch = fpsi::silentOtBatchSize;

    u64 nextPowerOfTwo(u64 value)
    {
        u64 result = 1;
        while (result < value) {
            result <<= 1;
        }
        return result;
    }

    u64 groupedOrAndCount(u64 inputSize)
    {
        if (inputSize == 1) {
            return 0;
        }

        // One AND per non-trivial leaf and one AND per non-public head mask.
        u64 count = 2 * (inputSize - 1);
        const bool powerOfTwo = (inputSize & (inputSize - 1)) == 0;

        // Brent-Kung reduce stages. Every pair normally computes both A and
        // B. At a power-of-two root only B is live afterwards.
        for (u64 offset = 1; offset < inputSize; offset <<= 1) {
            const u64 first = 2 * offset - 1;
            if (first >= inputSize) {
                continue;
            }
            const u64 pairs = 1 + (inputSize - 1 - first) / (2 * offset);
            const bool keepA = !(powerOfTwo && offset == inputSize / 2);
            count += pairs * (keepA ? 2 : 1);
        }

        // Brent-Kung distribution stages. The final stage produces terminal
        // prefix values, so only B is needed there.
        for (u64 offset = nextPowerOfTwo(inputSize) >> 2; offset != 0; offset >>= 1) {
            const u64 first = 3 * offset - 1;
            if (first >= inputSize) {
                continue;
            }
            const u64 pairs = 1 + (inputSize - 1 - first) / (2 * offset);
            count += pairs * (offset == 1 ? 1 : 2);
        }
        return count;
    }

    void validateOrInput(u32 partyIdx, const BitVector &matchShare, const BitVector &sameShare)
    {
        if (partyIdx > 1) {
            throw std::invalid_argument("grouped OR party index must be 0 or 1");
        }
        if (matchShare.size() == 0 || matchShare.size() != sameShare.size()) {
            throw std::invalid_argument("grouped OR shares must have the same non-zero size");
        }
    }

    // A fresh Boolean Beaver triple per AND. Neither party learns the full
    // a or b: native ROT choices and the unchosen sender pads remain private.
    class SilentAndPool {
    public:
        SilentAndPool(u32 partyIdx, u64 totalCount, u64 maxBatchSize, coproto::Socket &socket)
            : mPartyIdx(partyIdx), mTotalCount(totalCount), mMaxBatchSize(maxBatchSize),
              mSocket(socket), mPrng(sysRandomSeed()), mA(totalCount), mB(totalCount), mC(totalCount)
        {
            if (!maxBatchSize) throw std::invalid_argument("Silent-OT pool batch size must not be zero");
        }

        void preprocess()
        {
            BitVector zero, one, choices, received;
            auto send = [&] {
                fpsi::randomOtSendBits(mTotalCount, zero, one, mPrng, mSocket,
                                      oc::DefaultMultType, 1, mMaxBatchSize);
            };
            auto receive = [&] {
                fpsi::randomOtReceiveBits(mTotalCount, choices, received, mPrng, mSocket,
                                         oc::DefaultMultType, 1, mMaxBatchSize);
            };
            if (mPartyIdx == 0) { send(); receive(); }
            else { receive(); send(); }
            for (u64 i = 0; i < mTotalCount; ++i) {
                const bool a = bool(zero[i]) ^ bool(one[i]);
                const bool b = choices[i];
                mA[i] = a;
                mB[i] = b;
                // received_i = zero_peer XOR (a_peer AND b_i).
                // Thus c_0 XOR c_1 = (a_0 XOR a_1) AND (b_0 XOR b_1).
                mC[i] = (a & b) ^ bool(zero[i]) ^ bool(received[i]);
            }
        }

        void andBatch(const BitVector &xShare, const BitVector &yShare, BitVector &outputShare)
        {
            if (xShare.size() != yShare.size())
                throw std::invalid_argument("pooled Silent-OT AND share sizes do not match");
            const u64 count = xShare.size();
            if (count > mTotalCount - mCursor)
                throw std::runtime_error("pooled Silent OT exhausted");
            outputShare.resize(count);
            BitVector masked(2 * count), peer(2 * count);
            for (u64 i = 0; i < count; ++i) {
                masked[2 * i] = bool(xShare[i]) ^ bool(mA[mCursor + i]);
                masked[2 * i + 1] = bool(yShare[i]) ^ bool(mB[mCursor + i]);
            }
            // Both messages are ready independently. Launch send and receive
            // together: one simultaneous opening, rather than two ordered RTTs.
            auto opening = coproto::sync_wait(coproto::when_all_ready(
                mSocket.send(masked), mSocket.recv(peer)));
            std::get<0>(opening).result();
            std::get<1>(opening).result();
            for (u64 i = 0; i < count; ++i) {
                const u64 j = mCursor + i;
                const bool e = bool(masked[2 * i]) ^ bool(peer[2 * i]);
                const bool f = bool(masked[2 * i + 1]) ^ bool(peer[2 * i + 1]);
                outputShare[i] = bool(mC[j]) ^ (e & bool(mB[j])) ^ (f & bool(mA[j]))
                                 ^ ((mPartyIdx == 0) & e & f);
            }
            mCursor += count;
        }

        u64 consumed() const { return mCursor; }

    private:
        u32 mPartyIdx;
        u64 mTotalCount;
        u64 mMaxBatchSize;
        coproto::Socket &mSocket;
        PRNG mPrng;
        BitVector mA, mB, mC;
        u64 mCursor = 0;
    };

    template <typename AndBatch>
    void combinePrefixStage(
        BitVector &treeA,
        BitVector &treeB,
        u64 offset,
        u64 first,
        bool keepA,
        AndBatch &andBatch)
    {
        if (first >= treeA.size()) {
            return;
        }

        const u64 pairCount = 1 + (treeA.size() - 1 - first) / (2 * offset);
        BitVector left(keepA ? 2 * pairCount : pairCount);
        BitVector right(keepA ? 2 * pairCount : pairCount);
        std::vector<u64> outputIndex(pairCount);
        BitVector outputB(pairCount);
        for (u64 pair = 0; pair < pairCount; ++pair) {
            const u64 output = first + pair * 2 * offset;
            const u64 before = output - offset;
            outputIndex[pair] = output;
            outputB[pair] = treeB[output];
            if (keepA) {
                left[2 * pair] = treeA[output];
                right[2 * pair] = treeA[before];
                left[2 * pair + 1] = treeA[output];
                right[2 * pair + 1] = treeB[before];
            } else {
                left[pair] = treeA[output];
                right[pair] = treeB[before];
            }
        }

        BitVector products;
        andBatch(left, right, products);
        for (u64 pair = 0; pair < pairCount; ++pair) {
            const u64 output = outputIndex[pair];
            if (keepA) {
                treeA[output] = products[2 * pair];
                treeB[output] = bool(outputB[pair]) ^ bool(products[2 * pair + 1]);
            } else {
                treeB[output] = bool(outputB[pair]) ^ bool(products[pair]);
            }
        }
    }

    template <typename AndBatch>
    void groupedOrCore(
        u32 partyIdx,
        const BitVector &matchShare,
        const BitVector &sameShare,
        BitVector &outputShare,
        AndBatch &andBatch)
    {
        const u64 inputSize = matchShare.size();
        BitVector revMatch(inputSize);
        BitVector revSame(inputSize);
        for (u64 j = 0; j < inputSize; ++j) {
            const u64 i = inputSize - 1 - j;
            revMatch[j] = matchShare[i];
            // In the reversed order, the predecessor of original position i
            // is original position i + 1.
            revSame[j] = i + 1 < inputSize ? bool(sameShare[i + 1]) : false;
        }
        if (inputSize == 1) {
            outputShare = matchShare;
            return;
        }

        // The first reversed item has no predecessor, so A[0] is publicly 0.
        // Only the remaining leaves require a secret AND.
        BitVector sameInput(inputSize - 1);
        BitVector notMatch(inputSize - 1);
        for (u64 j = 1; j < inputSize; ++j) {
            sameInput[j - 1] = revSame[j];
            notMatch[j - 1] = bool(revMatch[j]) ^ (partyIdx == 0);
        }
        BitVector leafA;
        andBatch(sameInput, notMatch, leafA);

        BitVector treeA(inputSize);
        treeA[0] = 0;
        for (u64 j = 1; j < inputSize; ++j) {
            treeA[j] = leafA[j - 1];
        }
        BitVector treeB = revMatch;

        // Work-efficient Brent-Kung inclusive prefix. A pair represents the
        // transform f(x) = B XOR (A AND x), where A and B are disjoint. Its B
        // component is the segmented OR of the represented prefix.
        const bool powerOfTwo = (inputSize & (inputSize - 1)) == 0;
        for (u64 offset = 1; offset < inputSize; offset <<= 1) {
            const bool keepA = !(powerOfTwo && offset == inputSize / 2);
            combinePrefixStage(treeA, treeB, offset, 2 * offset - 1, keepA, andBatch);
        }
        for (u64 offset = nextPowerOfTwo(inputSize) >> 2; offset != 0; offset >>= 1) {
            combinePrefixStage(treeA, treeB, offset, 3 * offset - 1, offset != 1, andBatch);
        }

        // Original position 0 is a public group head. All other positions use
        // the private head bit NOT same[i].
        BitVector prefixOr(inputSize - 1);
        BitVector head(inputSize - 1);
        for (u64 j = 0; j + 1 < inputSize; ++j) {
            const u64 i = inputSize - 1 - j;
            prefixOr[j] = treeB[j];
            head[j] = bool(sameShare[i]) ^ (partyIdx == 0);
        }
        BitVector maskedOr;
        andBatch(prefixOr, head, maskedOr);
        outputShare.resize(inputSize);
        outputShare[0] = treeB[inputSize - 1];
        for (u64 j = 0; j + 1 < inputSize; ++j) {
            outputShare[inputSize - 1 - j] = maskedOr[j];
        }
    }

    void groupedOrPooled(
        u32 partyIdx,
        const BitVector &matchShare,
        const BitVector &sameShare,
        BitVector &outputShare,
        coproto::Socket &socket,
        u64 maxBatchSize)
    {
        validateOrInput(partyIdx, matchShare, sameShare);
        const u64 totalAnds = groupedOrAndCount(matchShare.size());
        SilentAndPool pool(partyIdx, totalAnds, maxBatchSize, socket);
        pool.preprocess();
        auto andBatch = [&](const BitVector &x, const BitVector &y, BitVector &z) {
            pool.andBatch(x, y, z);
        };
        groupedOrCore(partyIdx, matchShare, sameShare, outputShare, andBatch);
        if (pool.consumed() != totalAnds) {
            throw std::runtime_error("grouped OR did not consume the complete Silent-OT pool");
        }
    }

} // namespace

void groupedOr(
    oc::u32 partyIdx,
    const oc::BitVector &matchShare,
    const oc::BitVector &sameShare,
    oc::BitVector &outputShare,
    coproto::Socket &socket,
    oc::u32 numThreads)
{
    (void)numThreads;
    groupedOrPooled(partyIdx, matchShare, sameShare, outputShare, socket, defaultSilentOtBatch);
}

} // namespace fpsi
