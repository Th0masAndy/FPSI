#include "Fpsi.h"
#include "SsFmat.h"
#include "B2a.h"
#include "Common.h"
#include "TestData.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cryptoTools/Circuit/BetaLibrary.h>
#include <cryptoTools/Common/Matrix.h>
#include <exception>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <thread>
#include <volePSI/GMW/Gmw.h>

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

BetaCircuit distinctOrCircuit(u64 cellsPerPoint)
{
    BetaCircuit circuit;
    BetaBundle input(cellsPerPoint), output(1);
    circuit.addInputBundle(input);
    circuit.addOutputBundle(output);
    std::vector<BetaWire> level(input.begin(), input.end());
    while (level.size() > 1) {
        std::vector<BetaWire> next;
        for (u64 i = 0; i < level.size(); i += 2) {
            BetaWire wire;
            circuit.addTempWire(wire);
            circuit.addGate(level[i], level[i + 1], GateType::Or, wire);
            next.push_back(wire);
        }
        level = std::move(next);
    }
    circuit.addCopy(level.front(), output.front());
    circuit.levelByAndDepth();
    return circuit;
}

// CA consumes ssFMat's default sender-major candidate order. Each sender
// contributes one bit even when several of its neighboring cells match.
u64 cardinalityShare(u32 party, const FpsiConfig &config,
    const BitVector &candidateShares, coproto::Socket &socket)
{
    const u64 cells = u64(1) << config.dimension;
    if (party > 1 || candidateShares.size() != config.n * cells) {
        throw std::invalid_argument("cardinality candidate share size or party mismatch");
    }
    Matrix<u8> input(config.n, (cells + 7) / 8, AllocType::Zeroed);
    for (u64 i = 0; i < config.n; ++i) {
        for (u64 z = 0; z < cells; ++z) {
            input(i, z / 8) |= u8(candidateShares[i * cells + z]) << (z % 8);
        }
    }
    auto circuit = distinctOrCircuit(cells);
    PRNG prng(sysRandomSeed());
    volePSI::Gmw gmw;
    gmw.init(config.n, circuit, 1, party, prng.get());
    gmw.setInput(0, input);
    coproto::sync_wait(gmw.run(socket));
    Matrix<u8> output(config.n, 1);
    gmw.getOutput(0, output);
    std::vector<block> bits(config.n);
    for (u64 i = 0; i < config.n; ++i) {
        bits[i] = block(0, output(i, 0) & 1);
    }
    std::vector<u64> arithmetic(config.n, 0);
    if (party == 1) {
        B2aSender converter(config.n, &socket);
        converter.b2a(bits, arithmetic);
    } else {
        B2aRecver converter(config.n, &socket);
        converter.b2a(bits, arithmetic);
    }
    return std::accumulate(arithmetic.begin(), arithmetic.end(), u64(0));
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

void runOffset(const FpsiConfig &config, bool cardinalityOnly)
{
    fpsi::OffsetFilter layout(config);
    if (config.n == 0 || config.trials <= 0 || config.intersectionSize > config.n) {
        throw std::invalid_argument("offset FPSI requires n > 0, try > 0 and inter <= n");
    }
    PRNG dataPrng(sysRandomSeed());
    const auto testCase = generateFpsiTestCase(config, dataPrng);
    auto candidates = fpsi::makeSsFmatCandidates(config, testCase.sendSet);
    fpsi::SsFmatSender sender(config, testCase.sendSet, std::move(candidates));
    fpsi::SsFmatReceiver receiver(config, testCase.recvSet);
    auto sockets = coproto::AsioSocket::makePair();
    const u64 cells = u64(1) << config.dimension;
    double matchingSeconds = 0;
    u64 matchingBytes = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int trial = 0; trial < config.trials; ++trial) {
        BitVector senderShares, receiverShares;
        const auto matchingStart = std::chrono::steady_clock::now();
        const u64 bytesStart = sockets[0].bytesSent() + sockets[0].bytesReceived();
        runPair(sockets,
            [&] { receiver.run(receiverShares, sockets[0]); },
            [&] { sender.run(senderShares, sockets[1]); });
        matchingSeconds += std::chrono::duration<double>(std::chrono::steady_clock::now() - matchingStart).count();
        matchingBytes += sockets[0].bytesSent() + sockets[0].bytesReceived() - bytesStart;

        if (cardinalityOnly) {
            u64 count = 0;
            runPair(sockets, [&] {
                const u64 local = cardinalityShare(0, config, receiverShares, sockets[0]);
                std::array<u64, 1> remote{};
                coproto::sync_wait(sockets[0].recv(remote));
                count = local + remote[0];
            }, [&] {
                const std::array<u64, 1> share{cardinalityShare(1, config, senderShares, sockets[1])};
                coproto::sync_wait(sockets[1].send(share));
            });
            if (count != testCase.expectedOutputIndices.size()) {
                throw std::runtime_error("offset cardinality does not match the expected distinct sender count");
            }
            std::cout << "Cardinality: " << count << std::endl;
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
    printFpsiResult(cardinalityOnly ? "offset-ca" : "offset", "recv", "uniqueCell",
        config.metric, config.dimension, config.delta, config.n, megabytes, seconds);
}

} // namespace

void fuzzyPsiOffset(const FpsiConfig &config)
{
    runOffset(config, false);
}

void fuzzyPsiOffsetCardinality(const FpsiConfig &config)
{
    runOffset(config, true);
}
