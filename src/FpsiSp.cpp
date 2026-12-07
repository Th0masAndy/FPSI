#include "FpsiSp.h"
#include "Fpsi.h"
#include "Common.h"
#include "Permute.h"
#include "Scan.h"
#include "TestData.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <iostream>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtSender.h>
#include <limits>
#include <stdexcept>
#include <thread>
#include <unordered_set>

namespace fpsi {
namespace {
using namespace oc;

block candidateTag(std::span<const u64> cellId)
{
    // Preserve FPSI-Cell's domain-separated 128-bit cell tag ("FPSISPCE").
    return blake3_hash(cellId, 0x4650534953504345ULL, 0x544147ULL);
}

// OT selects tag when the XOR of the two choice shares is 1, else zero.
// The tags and choice shares are already aligned under the private permutation.
void sendSelectedTags(const std::vector<block> &tags, const BitVector &shares,
    coproto::Socket &socket)
{
    const u64 count = tags.size();
    PRNG prng(sysRandomSeed());
    SilentOtExtSender ot;
    ot.mMultType = type;
    ot.configure(count, 128);
    coproto::sync_wait(ot.genSilentBaseOts(prng, socket));
    std::vector<std::array<block, 2>> pads(count);
    coproto::sync_wait(ot.send(pads, prng, socket));
    std::vector<block> masks(count);
    for (u64 i = 0; i < count; ++i) {
        masks[i] = prng.get<block>();
        pads[i][0] ^= masks[i] ^ (shares[i] ? tags[i] : ZeroBlock);
        pads[i][1] ^= masks[i] ^ (shares[i] ? ZeroBlock : tags[i]);
    }
    coproto::sync_wait(socket.send(pads));
    sendBlocks(socket, masks);
}

void receiveSelectedTags(const BitVector &shares, std::vector<block> &tags,
    coproto::Socket &socket)
{
    const u64 count = shares.size();
    PRNG prng(sysRandomSeed());
    SilentOtExtReceiver ot;
    ot.mMultType = type;
    ot.configure(count, 128);
    coproto::sync_wait(ot.genSilentBaseOts(prng, socket));
    tags.resize(count);
    coproto::sync_wait(ot.receive(shares, tags, prng, socket));
    std::vector<std::array<block, 2>> corrections(count);
    coproto::sync_wait(socket.recv(corrections));
    std::vector<block> masks(count);
    recvBlocks(socket, masks);
    for (u64 i = 0; i < count; ++i) tags[i] ^= corrections[i][shares[i] ? 1 : 0] ^ masks[i];
}

} // namespace

SpSender::SpSender(const SsFmatCandidates &candidates)
{
    const u64 count = candidates.cells.size();
    if (!count || candidates.senderIndices.size() != count
        || count > static_cast<u64>(std::numeric_limits<int32_t>::max())) {
        throw std::invalid_argument("SP requires a non-empty candidate table within INT32_MAX");
    }
    mCandidateCount = count;
    mSameCell.resize(count);
    mTags.resize(count);
    std::unordered_set<std::span<const u64>, PointHash, PointEqual> groups;
    groups.reserve(count);
    for (u64 i = 0; i < count; ++i) {
        const bool same = i && PointEqual{}(candidates.cells[i - 1], candidates.cells[i]);
        mSameCell[i] = same;
        if (!same && !groups.insert(candidates.cells[i]).second) {
            throw std::invalid_argument("SP requires all candidates for a cell to be contiguous");
        }
        mTags[i] = same ? mTags[i - 1] : candidateTag(candidates.cells[i]);
    }
}

SpSender::SpSender(const FpsiConfig &config)
    : mCandidateCount(OffsetFilter(config).candidateCount()),
      mGroupSize(u64(1) << config.dimension)
{
    if (!config.n || mCandidateCount > static_cast<u64>(std::numeric_limits<int32_t>::max())) {
        throw std::invalid_argument("SP requires a non-empty candidate table within INT32_MAX");
    }
}

SpReceiver::SpReceiver(const FpsiConfig &config, const PointSet &recvSet, bool senderSided)
    : mCandidateCount(OffsetFilter(config).candidateCount())
{
    if (!config.n || recvSet.size() != config.n || recvSet.dim() != config.dimension
        || mCandidateCount > static_cast<u64>(std::numeric_limits<int32_t>::max())) {
        throw std::invalid_argument("SP receiver input shape or candidate count is invalid");
    }
    if (senderSided) {
        mGroupSize = u64(1) << config.dimension;
        return;
    }
    mTags.resize(config.n);
    for (u64 i = 0; i < config.n; ++i) mTags[i] = candidateTag(cell(recvSet[i], 2 * u64(config.delta)));
}

void SpSender::run(const BitVector &matchShares, coproto::Socket &socket) const
{
    if (matchShares.size() != mCandidateCount) throw std::invalid_argument("SP sender share size mismatch");
    if (mGroupSize) {
        BitVector pointShares;
        orGroups(1, matchShares, mGroupSize, pointShares, socket);
        coproto::sync_wait(socket.send(pointShares));
        return;
    }
    BitVector grouped, shuffled;
    groupedOr(1, matchShares, mSameCell, grouped, socket);
    std::vector<u32> permutation;
    permuteShares(1, grouped, shuffled, permutation, socket);
    std::vector<block> tags(mTags.size());
    for (u64 i = 0; i < tags.size(); ++i) tags[i] = mTags[permutation[i]];
    sendSelectedTags(tags, shuffled, socket);
}

void SpReceiver::run(const BitVector &matchShares, std::vector<u64> &matches,
    coproto::Socket &socket) const
{
    if (matchShares.size() != mCandidateCount) throw std::invalid_argument("SP receiver share size mismatch");
    if (mGroupSize) {
        BitVector pointShares, remote(mCandidateCount / mGroupSize);
        orGroups(0, matchShares, mGroupSize, pointShares, socket);
        coproto::sync_wait(socket.recv(remote));
        matches.clear();
        for (u64 i = 0; i < pointShares.size(); ++i) {
            if (bool(pointShares[i]) ^ bool(remote[i])) matches.push_back(i);
        }
        return;
    }
    BitVector same(mCandidateCount), grouped, shuffled;
    groupedOr(0, matchShares, same, grouped, socket);
    std::vector<u32> unused;
    permuteShares(0, grouped, shuffled, unused, socket);
    std::vector<block> tags;
    receiveSelectedTags(shuffled, tags, socket);
    std::unordered_set<block> selected;
    for (const auto tag : tags) if (tag != ZeroBlock) selected.insert(tag);
    matches.clear();
    for (u64 i = 0; i < mTags.size(); ++i) if (selected.contains(mTags[i])) matches.push_back(i);
}

} // namespace fpsi

void fuzzyPsiSp(const FpsiConfig &config, bool senderSided)
{
    using namespace oc;
    fpsi::OffsetFilter layout(config);
    if (!config.n || config.trials <= 0 || config.intersectionSize > config.n
        || layout.candidateCount() > static_cast<u64>(std::numeric_limits<int32_t>::max())) {
        throw std::invalid_argument("SP requires n > 0, try > 0, inter <= n and at most INT32_MAX candidates");
    }
    PRNG prng(sysRandomSeed());
    auto data = generateFpsiTestCase(config, prng);
    // Exercise several senders matching the same receiver without changing
    // the expected distinct receiver output.
    if (!senderSided && config.intersectionSize && config.intersectionSize < config.n) {
        std::vector<u8> planted(config.n, 0);
        for (auto i : data.expectedOutputIndices) planted[i] = 1;
        const u64 extra = std::find(planted.begin(), planted.end(), u8(0)) - planted.begin();
        const auto source = data.sendSet[data.expectedOutputIndices.front()];
        std::copy(source.begin(), source.end(), data.sendSet[extra].begin());
    }
    auto expected = data.receiverMatchIndices;
    std::sort(expected.begin(), expected.end());
    const auto &candidateSet = senderSided ? data.recvSet : data.sendSet;
    const auto &uniqueSet = senderSided ? data.sendSet : data.recvSet;
    auto candidates = fpsi::makeSsFmatCandidates(config, candidateSet);
    const auto groupStart = std::chrono::steady_clock::now();
    if (!senderSided) fpsi::groupSsFmatCandidates(candidates);
    const double groupSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - groupStart).count();
    auto spSender = senderSided ? fpsi::SpSender(config) : fpsi::SpSender(candidates);
    fpsi::SpReceiver spReceiver(config, data.recvSet, senderSided);
    fpsi::SsFmatSender candidateParty(config, candidateSet, std::move(candidates));
    fpsi::SsFmatReceiver uniqueParty(config, uniqueSet);
    auto sockets = coproto::AsioSocket::makePair();
    auto runPair = [&](auto receiverFn, auto senderFn) {
        std::exception_ptr errors[2];
        auto run = [&](u32 party, auto &fn) {
            try { fn(); } catch (...) {
                errors[party] = std::current_exception();
                try { coproto::sync_wait(sockets[party].close()); } catch (...) {}
            }
        };
        std::thread r([&] { run(0, receiverFn); }), s([&] { run(1, senderFn); });
        r.join(); s.join();
        for (const auto &error : errors) if (error) std::rethrow_exception(error);
    };
    double matchingSeconds = 0;
    u64 matchingBytes = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int trial = 0; trial < config.trials; ++trial) {
        BitVector senderShares, receiverShares;
        const auto matchStart = std::chrono::steady_clock::now();
        const auto bytesStart = sockets[0].bytesSent() + sockets[0].bytesReceived();
        runPair([&] {
            if (senderSided) candidateParty.run(receiverShares, sockets[0]);
            else uniqueParty.run(receiverShares, sockets[0]);
        }, [&] {
            if (senderSided) uniqueParty.run(senderShares, sockets[1]);
            else candidateParty.run(senderShares, sockets[1]);
        });
        matchingSeconds += std::chrono::duration<double>(std::chrono::steady_clock::now() - matchStart).count();
        matchingBytes += sockets[0].bytesSent() + sockets[0].bytesReceived() - bytesStart;
        std::vector<u64> matches;
        runPair([&] { spReceiver.run(receiverShares, matches, sockets[0]); },
            [&] { spSender.run(senderShares, sockets[1]); });
        if (matches != expected) throw std::runtime_error("SP receiver matches differ from the expected output");
        if (config.verbose) std::cout << "FPSI-SP receiver matches: " << matches.size() << '/' << config.n << std::endl;
    }
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() / config.trials;
    const double bytes = double(sockets[0].bytesSent() + sockets[0].bytesReceived()) / config.trials;
    if (config.verbose) {
        if (!senderSided) std::cout << "SP local candidate grouping: " << groupSeconds << " s (before protocol)" << std::endl;
        std::cout << "ssFMat candidates: " << layout.candidateCount()
                  << ", comm: " << matchingBytes / 1048576.0 / config.trials
                  << " MB, time: " << matchingSeconds / config.trials << " s" << std::endl;
    }
    printFpsiResult("sp", senderSided ? "send" : "recv", "uniqueCell", config.metric, config.dimension,
        config.delta, config.n, bytes / 1048576.0, seconds);
}
