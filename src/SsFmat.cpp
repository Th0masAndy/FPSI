#include "SsFmat.h"
#include "Mux.h"
#include "SoOpprf.h"
#include <algorithm>
#include <bit>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <utility>
#include <unordered_map>

namespace fpsi {
using namespace oc;
namespace {

void validatePoints(const FpsiConfig &config, const PointSet &points)
{
    if (config.n == 0 || points.size() != config.n || points.dim() != config.dimension) {
        throw std::invalid_argument("ssFMat requires non-empty point sets matching n and dimension");
    }
}

u64 queryCount(const OffsetFilter &filter, u64 tagBits)
{
    const u64 blocks = filter.payloadBlockCount(tagBits);
    if (filter.candidateCount() > std::vector<block>().max_size() / blocks
        || filter.candidateCount() > std::numeric_limits<u32>::max()) {
        throw std::length_error("ssFMat query count exceeds the OPPRF or equality-test limit");
    }
    return filter.candidateCount() * blocks;
}

void validateSenderCoordinates(const PointSet &points, u64 delta)
{
    for (const u64 coordinate : points.data()) {
        if (coordinate < delta || coordinate > std::numeric_limits<u64>::max() - delta) {
            throw std::invalid_argument("ssFMat sender coordinate needs delta margin within the uint64 domain");
        }
    }
}

} // namespace

SsFmatCandidates makeSsFmatCandidates(const FpsiConfig &config, const PointSet &sendSet)
{
    OffsetFilter filter(config);
    validatePoints(config, sendSet);
    queryCount(filter, 40 + std::bit_width(filter.candidateCount() - 1));
    validateSenderCoordinates(sendSet, config.delta);
    const u64 cells = u64(1) << config.dimension;
    SsFmatCandidates result {PointSet(filter.candidateCount(), config.dimension),
        std::vector<u64>(filter.candidateCount())};
    for (u64 i = 0; i < config.n; ++i) {
        const auto neighbors = neigh(sendSet[i], config.delta);
        for (u64 z = 0; z < cells; ++z) {
            std::copy(neighbors[z].begin(), neighbors[z].end(), result.cells[i * cells + z].begin());
            result.senderIndices[i * cells + z] = i;
        }
    }
    return result;
}

void groupSsFmatCandidates(SsFmatCandidates &candidates)
{
    const u64 count = candidates.cells.size();
    if (candidates.senderIndices.size() != count) {
        throw std::invalid_argument("candidate cells and sender indices must have equal sizes");
    }
    if (count < 2) return;
    std::vector<u64> group(count), positions;
    {
        // Keys point into the unchanged original table; no per-key coordinate copy.
        std::unordered_map<std::span<const u64>, u64, PointHash, PointEqual> groups;
        groups.reserve(count);
        for (u64 i = 0; i < count; ++i) {
            const auto [it, inserted] = groups.try_emplace(candidates.cells[i], positions.size());
            if (inserted) positions.push_back(0);
            group[i] = it->second;
            ++positions[group[i]];
        }
    }
    u64 start = 0;
    for (auto &position : positions) {
        const u64 length = position;
        position = start;
        start += length;
    }
    SsFmatCandidates grouped{PointSet(count, candidates.cells.dim()), std::vector<u64>(count)};
    for (u64 i = 0; i < count; ++i) {
        const u64 dest = positions[group[i]]++;
        std::copy(candidates.cells[i].begin(), candidates.cells[i].end(), grouped.cells[dest].begin());
        grouped.senderIndices[dest] = candidates.senderIndices[i];
    }
    candidates = std::move(grouped);
}

SsFmatSender::SsFmatSender(const FpsiConfig &config, const PointSet &sendSet, SsFmatCandidates candidates)
    : mFilter(config), mCandidates(std::move(candidates))
{
    validatePoints(config, sendSet);
    validateSenderCoordinates(sendSet, config.delta);
    const u64 count = mFilter.candidateCount();
    mTagBits = 40 + std::bit_width(count - 1);
    const u64 queries = queryCount(mFilter, mTagBits);
    const u64 blocks = mFilter.payloadBlockCount(mTagBits);
    mNumKeyValues = config.n * blocks;
    if (mCandidates.cells.size() != count || mCandidates.cells.dim() != config.dimension
        || mCandidates.senderIndices.size() != count) {
        throw std::invalid_argument("ssFMat candidate table shape mismatch");
    }
    const u64 delta = config.delta;
    const u64 cellSize = 2 * delta;
    const u64 width = std::bit_width(cellSize - 1);
    const u64 mask = (u64(1) << width) - 1;
    const u64 cellsPerPoint = u64(1) << config.dimension;
    BitVector seen(count);
    mQueryKeys.resize(queries);
    mThresholds.resize(count * config.dimension);
    mFlip.resize(mThresholds.size());
    for (u64 i = 0; i < count; ++i) {
        const u64 senderIndex = mCandidates.senderIndices[i];
        if (senderIndex >= config.n) {
            throw std::invalid_argument("ssFMat candidate sender index is out of range");
        }
        const auto point = sendSet[senderIndex];
        const auto cellId = mCandidates.cells[i];
        u64 neighborIndex = 0;
        for (u64 k = 0; k < config.dimension; ++k) {
            const u64 lower = (point[k] - delta) / cellSize;
            const u64 upper = (point[k] + delta) / cellSize;
            if (cellId[k] != lower && cellId[k] != upper) {
                throw std::invalid_argument("ssFMat candidate is not a neighboring cell");
            }
            neighborIndex |= u64(cellId[k] == upper) << k;
            const auto relative = static_cast<__int128>(point[k])
                - static_cast<__int128>(cellId[k]) * cellSize;
            const bool flip = relative >= static_cast<__int128>(delta);
            const auto threshold = flip ? relative - delta : relative + delta;
            if (threshold < 0 || threshold >= cellSize) {
                throw std::invalid_argument("ssFMat candidate threshold is outside its cell");
            }
            mFlip[i * config.dimension + k] = flip;
            mThresholds[i * config.dimension + k] = static_cast<u64>(threshold) ^ (flip ? mask : 0);
        }
        const u64 canonicalIndex = senderIndex * cellsPerPoint + neighborIndex;
        if (seen[canonicalIndex]) {
            throw std::invalid_argument("ssFMat candidate table contains a duplicate");
        }
        seen[canonicalIndex] = 1;
        for (u64 chunk = 0; chunk < blocks; ++chunk) {
            mQueryKeys[i * blocks + chunk] = OffsetFilter::payloadKey(cellId, chunk);
        }
    }
}

SsFmatReceiver::SsFmatReceiver(const FpsiConfig &config, const PointSet &recvSet)
    : mFilter(config)
{
    validatePoints(config, recvSet);
    mTagBits = 40 + std::bit_width(mFilter.candidateCount() - 1);
    mQueryCount = queryCount(mFilter, mTagBits);
    const u64 blocks = mFilter.payloadBlockCount(mTagBits);
    const u64 cellSize = 2 * static_cast<u64>(config.delta);
    PointSet ids(config.n, config.dimension);
    for (u64 i = 0; i < config.n; ++i) {
        for (u64 k = 0; k < config.dimension; ++k) {
            ids[i][k] = recvSet[i][k] / cellSize;
        }
    }
    std::vector<u64> order(config.n);
    std::iota(order.begin(), order.end(), 0);
    std::sort(order.begin(), order.end(), [&](u64 a, u64 b) {
        return std::lexicographical_compare(ids[a].begin(), ids[a].end(), ids[b].begin(), ids[b].end());
    });
    for (u64 i = 1; i < config.n; ++i) {
        if (std::equal(ids[order[i - 1]].begin(), ids[order[i - 1]].end(), ids[order[i]].begin())) {
            throw std::invalid_argument("ssFMat unique-cell party requires at most one point per cell");
        }
    }
    mKeys.reserve(config.n * blocks);
    mValues.reserve(config.n * blocks);
    for (u64 i = 0; i < config.n; ++i) {
        const auto payload = mFilter.packPayload(recvSet[i], ids[i], mTagBits);
        for (u64 chunk = 0; chunk < blocks; ++chunk) {
            mKeys.push_back(OffsetFilter::payloadKey(ids[i], chunk));
            mValues.push_back(payload[chunk]);
        }
    }
}

void SsFmatSender::run(BitVector &matchShares, coproto::Socket &socket,
    std::vector<block> *offsetShares)
{
    std::vector<block> payload(mQueryKeys.size()), tags, offsets;
    SoOPPRFRecver opprf(mQueryKeys.size(), mNumKeyValues, 1, false, &socket);
    opprf.OPPRF(mQueryKeys, payload);
    mFilter.unpackPayloadShares(payload, mTagBits, tags, offsets);
    BitVector validity;
    ssPEQT(1, tags, validity, socket, 1);
    mFilter.run(1, validity, offsets, mThresholds, mFlip, matchShares, socket);
    if (offsetShares) *offsetShares = std::move(offsets);
}

void SsFmatReceiver::run(BitVector &matchShares, coproto::Socket &socket,
    std::vector<block> *offsetShares)
{
    std::vector<block> payload(mQueryCount), tags, offsets;
    SoOPPRFSender opprf(mQueryCount, mKeys.size(), 1, false, &socket);
    opprf.OPPRF(mKeys, mValues, payload);
    mFilter.unpackPayloadShares(payload, mTagBits, tags, offsets);
    BitVector validity;
    ssPEQT(0, tags, validity, socket, 1);
    mFilter.run(0, validity, offsets, {}, {}, matchShares, socket);
    if (offsetShares) *offsetShares = std::move(offsets);
}

} // namespace fpsi
