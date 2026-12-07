#include "Fpsi.h"
#include "SsFmat.h"
#include "B2a.h"
#include "Common.h"
#include "Scan.h"
#include "TestData.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <iostream>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <thread>
#include <unordered_set>

namespace {
using namespace oc;

template<typename Receiver, typename Sender>
void runPair(std::array<coproto::AsioSocket, 2> &sockets, Receiver receiver, Sender sender)
{
    std::exception_ptr errors[2];
    auto run = [&](u32 party, auto &fn) {
        try {
            fn();
        } catch (...) {
            errors[party] = std::current_exception();
            try { coproto::sync_wait(sockets[party].close()); } catch (...) {}
        }
    };
    std::thread receiverThread([&] { run(0, receiver); });
    std::thread senderThread([&] { run(1, sender); });
    receiverThread.join();
    senderThread.join();
    for (const auto &error : errors) {
        if (error) std::rethrow_exception(error);
    }
}

// Sum Boolean shares after either fixed per-point OR or private per-cell OR.
u64 cardinalityShare(u32 party, const BitVector &matchShares, coproto::Socket &socket)
{
    if (party > 1) {
        throw std::invalid_argument("cardinality party must be 0 or 1");
    }
    const u64 count = matchShares.size();
    if (!count) return 0;
    std::vector<block> bits(count);
    for (u64 i = 0; i < count; ++i) {
        bits[i] = block(0, matchShares[i]);
    }
    std::vector<u64> arithmetic(count, 0);
    if (party == 1) {
        B2aSender converter(count, &socket);
        converter.b2a(bits, arithmetic);
    } else {
        B2aRecver converter(count, &socket);
        converter.b2a(bits, arithmetic);
    }
    return std::accumulate(arithmetic.begin(), arithmetic.end(), u64(0));
}

u64 offsetCiphertextSize(const fpsi::OffsetFilter &layout)
{
    const u64 bytes = (layout.offsetBits() + 7) / 8;
    if (layout.candidateCount() > std::vector<u8>().max_size() / bytes) {
        throw std::length_error("offset transfer payload is too large");
    }
    // The legacy transport's byte-buffer logging reads at least eight bytes.
    return std::max<u64>(8, layout.candidateCount() * bytes);
}

// One OT per candidate releases the sender's offset share only for choice 1.
// The zero branch is public, so only the choice-1 ciphertext is transmitted.
void sendOffsetShares(const FpsiConfig &config, const std::vector<block> &offsets,
    coproto::Socket &socket)
{
    fpsi::OffsetFilter layout(config);
    const u64 count = layout.candidateCount(), blocks = layout.offsetBlockCount();
    const u64 bytes = (layout.offsetBits() + 7) / 8;
    if (!count || offsets.size() != count * blocks) {
        throw std::invalid_argument("offset transfer sender share size mismatch");
    }
    std::vector<u8> ciphertext(offsetCiphertextSize(layout));
    PRNG prng(sysRandomSeed());
    SilentOtExtSender ot;
    ot.mMultType = type;
    ot.configure(count, 128);
    coproto::sync_wait(ot.genSilentBaseOts(prng, socket));
    std::vector<std::array<block, 2>> messages(count);
    coproto::sync_wait(ot.send(messages, prng, socket));
    PRNG pad;
    for (u64 i = 0; i < count; ++i) {
        pad.SetSeed(messages[i][1]);
        auto *dest = ciphertext.data() + i * bytes;
        pad.get(dest, bytes);
        const auto *source = reinterpret_cast<const u8 *>(offsets.data() + i * blocks);
        for (u64 j = 0; j < bytes; ++j) dest[j] ^= source[j];
    }
    sendBytes(socket, ciphertext);
}

PointSet receiveOffsetPoints(const FpsiConfig &config, const PointSet &cells,
    BitVector &choices, const std::vector<block> &offsets, coproto::Socket &socket)
{
    fpsi::OffsetFilter layout(config);
    const u64 count = layout.candidateCount(), blocks = layout.offsetBlockCount();
    const u64 bytes = (layout.offsetBits() + 7) / 8;
    if (!count || offsets.size() != count * blocks || choices.size() != count
        || cells.size() != count || cells.dim() != config.dimension) {
        throw std::invalid_argument("offset transfer receiver input size mismatch");
    }
    std::vector<u8> ciphertext(offsetCiphertextSize(layout));
    PRNG prng(sysRandomSeed());
    SilentOtExtReceiver ot;
    ot.mMultType = type;
    ot.configure(count, 128);
    coproto::sync_wait(ot.genSilentBaseOts(prng, socket));
    std::vector<block> messages(count);
    coproto::sync_wait(ot.receive(choices, messages, prng, socket));
    recvBytes(socket, ciphertext);
    PointSet points(0, config.dimension);
    // Sender cells are unique. Recover a repeated matching cell only once.
    std::unordered_set<std::span<const u64>, PointHash, PointEqual> recovered;
    std::vector<u8> decoded(bytes);
    const u64 cellSize = 2 * u64(config.delta), width = std::bit_width(cellSize - 1);
    PRNG pad;
    for (u64 i = 0; i < count; ++i) {
        if (!choices[i] || !recovered.insert(cells[i]).second) continue;
        pad.SetSeed(messages[i]);
        pad.get(decoded.data(), decoded.size());
        const auto *own = reinterpret_cast<const u8 *>(offsets.data() + i * blocks);
        for (u64 j = 0; j < bytes; ++j) decoded[j] ^= ciphertext[i * bytes + j] ^ own[j];
        std::vector<u64> point(config.dimension);
        for (u64 k = 0; k < config.dimension; ++k) {
            u64 offset = 0;
            for (u64 bit = 0; bit < width; ++bit) {
                const u64 index = k * width + bit;
                offset |= u64((decoded[index / 8] >> (index % 8)) & 1) << bit;
            }
            if (offset >= cellSize
                || cells[i][k] > (std::numeric_limits<u64>::max() - offset) / cellSize) {
                throw std::runtime_error("recovered sender coordinate is outside its cell or uint64 domain");
            }
            point[k] = cells[i][k] * cellSize + offset;
        }
        points.push_back(point);
    }
    return points;
}

void verifyRecoveredPoints(const FpsiTestCase &testCase, const PointSet &points)
{
    std::unordered_set<std::span<const u64>, PointHash, PointEqual> expected;
    for (u64 index : testCase.expectedOutputIndices) expected.insert(testCase.sendSet[index]);
    if (points.size() != expected.size()) {
        throw std::runtime_error("sender-sided FPSI recovered sender count mismatch");
    }
    for (u64 i = 0; i < points.size(); ++i) {
        if (expected.erase(points[i]) != 1) {
            throw std::runtime_error("sender-sided FPSI recovered incorrect or duplicate coordinates");
        }
    }
    std::cout << "Total " << points.size() << '/' << testCase.expectedOutputIndices.size()
              << " matches found!" << std::endl;
}

void verifyTransferredElements(const PointSet &sendSet, const std::vector<u8> &choices,
    const std::vector<std::vector<block>> &elements)
{
    u64 row = 0;
    for (u64 i = 0; i < sendSet.size(); ++i) {
        if (!choices[i]) continue;
        if (row >= elements.size() || elements[row].size() != (sendSet.dim() + 1) / 2) {
            throw std::runtime_error("offset FPSI transferred element count/shape mismatch");
        }
        for (u64 j = 0; j < sendSet.dim(); ++j) {
            const u64 coordinate = j % 2 == 0 ? high(elements[row][j / 2]) : low(elements[row][j / 2]);
            if (coordinate != sendSet[i][j]) {
                throw std::runtime_error("offset FPSI transferred coordinates do not match the selected sender element");
            }
        }
        ++row;
    }
    if (row != elements.size()) {
        throw std::runtime_error("offset FPSI transferred extra elements");
    }
}

void runOffset(const FpsiConfig &config, bool cardinalityOnly, bool senderSided)
{
    fpsi::OffsetFilter layout(config);
    if (config.n == 0 || config.trials <= 0 || config.intersectionSize > config.n) {
        throw std::invalid_argument("offset FPSI requires n > 0, try > 0 and inter <= n");
    }
    PRNG dataPrng(sysRandomSeed());
    const auto testCase = generateFpsiTestCase(config, dataPrng);
    const auto &candidateSet = senderSided ? testCase.recvSet : testCase.sendSet;
    const auto &uniqueSet = senderSided ? testCase.sendSet : testCase.recvSet;
    auto candidates = fpsi::makeSsFmatCandidates(config, candidateSet);
    BitVector sameCell;
    if (senderSided && cardinalityOnly) {
        fpsi::groupSsFmatCandidates(candidates);
        sameCell.resize(candidates.cells.size());
        for (u64 i = 1; i < candidates.cells.size(); ++i) {
            sameCell[i] = PointEqual{}(candidates.cells[i - 1], candidates.cells[i]);
        }
    }
    fpsi::SsFmatSender candidateParty(config, candidateSet, std::move(candidates));
    fpsi::SsFmatReceiver uniqueParty(config, uniqueSet);
    auto sockets = coproto::AsioSocket::makePair();
    const u64 cells = u64(1) << config.dimension;
    double matchingSeconds = 0;
    u64 matchingBytes = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int trial = 0; trial < config.trials; ++trial) {
        BitVector senderShares, receiverShares;
        std::vector<block> senderOffsets, receiverOffsets;
        const bool retainOffsets = senderSided && !cardinalityOnly;
        const auto matchingStart = std::chrono::steady_clock::now();
        const u64 bytesStart = sockets[0].bytesSent() + sockets[0].bytesReceived();
        runPair(sockets,
            [&] {
                if (senderSided) candidateParty.run(receiverShares, sockets[0], retainOffsets ? &receiverOffsets : nullptr);
                else uniqueParty.run(receiverShares, sockets[0]);
            },
            [&] {
                if (senderSided) uniqueParty.run(senderShares, sockets[1], retainOffsets ? &senderOffsets : nullptr);
                else candidateParty.run(senderShares, sockets[1]);
            });
        matchingSeconds += std::chrono::duration<double>(std::chrono::steady_clock::now() - matchingStart).count();
        matchingBytes += sockets[0].bytesSent() + sockets[0].bytesReceived() - bytesStart;

        if (cardinalityOnly) {
            u64 count = 0;
            runPair(sockets, [&] {
                BitVector distinct;
                if (senderSided) fpsi::groupedOr(0, receiverShares, sameCell, distinct, sockets[0]);
                else fpsi::orGroups(0, receiverShares, cells, distinct, sockets[0]);
                const u64 local = cardinalityShare(0, distinct, sockets[0]);
                std::array<u64, 1> remote{};
                coproto::sync_wait(sockets[0].recv(remote));
                count = local + remote[0];
            }, [&] {
                BitVector distinct;
                if (senderSided) {
                    BitVector zero(layout.candidateCount());
                    fpsi::groupedOr(1, senderShares, zero, distinct, sockets[1]);
                } else fpsi::orGroups(1, senderShares, cells, distinct, sockets[1]);
                const std::array<u64, 1> share{cardinalityShare(1, distinct, sockets[1])};
                coproto::sync_wait(sockets[1].send(share));
            });
            if (count != testCase.expectedOutputIndices.size()) {
                throw std::runtime_error("offset cardinality does not match the expected distinct sender count");
            }
            std::cout << "Cardinality: " << count << std::endl;
        } else if (senderSided) {
            PointSet points;
            runPair(sockets, [&] {
                BitVector remote(layout.candidateCount());
                coproto::sync_wait(sockets[0].recv(remote));
                BitVector choices = receiverShares ^ remote;
                points = receiveOffsetPoints(config, candidateParty.candidates().cells,
                    choices, receiverOffsets, sockets[0]);
            }, [&] {
                coproto::sync_wait(sockets[1].send(senderShares));
                sendOffsetShares(config, senderOffsets, sockets[1]);
            });
            verifyRecoveredPoints(testCase, points);
        } else {
            std::vector<u8> choices(config.n, 0);
            runPair(sockets, [&] {
                BitVector remote(layout.candidateCount());
                coproto::sync_wait(sockets[0].recv(remote));
                for (u64 i = 0; i < config.n; ++i) {
                    for (u64 z = 0; z < cells; ++z) {
                        choices[i] |= bool(remote[i * cells + z]) ^ bool(receiverShares[i * cells + z]);
                    }
                }
            }, [&] { coproto::sync_wait(sockets[1].send(senderShares)); });
            correctCheck(choices, testCase.expectedOutputIndices);
            std::vector<std::vector<block>> elements;
            transferElements(testCase.sendSet, choices, elements, sockets, true);
            verifyTransferredElements(testCase.sendSet, choices, elements);
        }
    }
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() / config.trials;
    const double megabytes = (sockets[0].bytesSent() + sockets[0].bytesReceived()) / 1048576.0 / config.trials;
    if (config.verbose) {
        std::cout << "ssFMat candidates: " << layout.candidateCount()
                  << ", comm: " << matchingBytes / 1048576.0 / config.trials
                  << " MB, time: " << matchingSeconds / config.trials << " s" << std::endl;
    }
    printFpsiResult(cardinalityOnly ? "offset-ca" : "offset", senderSided ? "send" : "recv", "uniqueCell",
        config.metric, config.dimension, config.delta, config.n, megabytes, seconds);
}

} // namespace

void fuzzyPsiOffset(const FpsiConfig &config, bool senderSided)
{
    runOffset(config, false, senderSided);
}

void fuzzyPsiOffsetCardinality(const FpsiConfig &config, bool senderSided)
{
    runOffset(config, true, senderSided);
}
