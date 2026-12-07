#include "OffsetFilter.h"
#include "And.h"
#include "Cmp.h"
#include "Common.h"
#include "Mul.h"
#include <algorithm>
#include <array>
#include <bit>
#include <cryptoTools/Circuit/BetaLibrary.h>
#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>
#include <volePSI/GMW/Gmw.h>

namespace fpsi {
using namespace oc;
namespace {

u64 checkedProduct(u64 lhs, u64 rhs)
{
    if (rhs != 0 && lhs > static_cast<u64>(std::numeric_limits<std::ptrdiff_t>::max()) / rhs) {
        throw std::length_error("offset buffer size overflows");
    }
    return lhs * rhs;
}

u64 ceilDiv(u64 value, u64 divisor)
{
    return value / divisor + (value % divisor != 0);
}

bool getBlockBit(const block &value, u64 bitIndex)
{
    std::array<u8, sizeof(block)> bytes{};
    std::memcpy(bytes.data(), &value, sizeof(block));
    return (bytes[bitIndex / 8] >> (bitIndex % 8)) & 1;
}

void setBlockBit(block &value, u64 bitIndex)
{
    std::array<u8, sizeof(block)> bytes{};
    std::memcpy(bytes.data(), &value, sizeof(block));
    bytes[bitIndex / 8] |= u8(1) << (bitIndex % 8);
    std::memcpy(&value, bytes.data(), sizeof(block));
}

void setMatrixBit(oc::Matrix<u8> &matrix, u64 row, u64 bitIndex, bool value)
{
    auto &byte = matrix(row, bitIndex / 8);
    const u8 mask = u8(1) << (bitIndex % 8);
    byte = value ? (byte | mask) : (byte & ~mask);
}

bool getMatrixBit(const oc::Matrix<u8> &matrix, u64 row, u64 bitIndex)
{
    return (matrix(row, bitIndex / 8) >> (bitIndex % 8)) & 1;
}

std::vector<block> packOffsets(std::span<const u64> point, std::span<const u64> cellId, u64 L, u64 b, u64 blkNum)
{
    std::vector<block> chunks(blkNum, ZeroBlock);
    for (u64 k = 0; k < point.size(); ++k) {
        const u64 origin = cellId[k] * L;
        const u64 offset = point[k] - origin;
        if (offset >= L) {
            throw std::runtime_error("receiver offset is outside its cell");
        }
        for (u64 bit = 0; bit < b; ++bit) {
            if ((offset >> bit) & 1) {
                const u64 packedBit = k * b + bit;
                setBlockBit(chunks[packedBit / 128], packedBit % 128);
            }
        }
    }
    return chunks;
}

std::vector<block> packPayloadImpl(
    std::span<const u64> point,
    std::span<const u64> cellId,
    u64 L,
    u64 b,
    u64 tagBits,
    u64 payloadBlkNum)
{
    const u64 offsetBits = point.size() * b;
    const u64 offsetBlkNum = ceilDiv(offsetBits, 128);
    if (payloadBlkNum != ceilDiv(tagBits + offsetBits, 128)) {
        throw std::invalid_argument("payload block count does not match packed bit length");
    }

    const auto offsets = packOffsets(point, cellId, L, b, offsetBlkNum);
    std::vector<block> payload(payloadBlkNum, ZeroBlock);
    // Keep the low tagBits zero for PEQT and place the offset immediately
    // afterwards, including when the boundary is not byte aligned.
    const auto *source = reinterpret_cast<const u8 *>(offsets.data());
    auto *destination = reinterpret_cast<u8 *>(payload.data());
    const u64 destinationByte = tagBits / 8;
    const u64 shift = tagBits % 8;
    const u64 offsetBytes = ceilDiv(offsetBits, 8);
    const u64 payloadBytes = payloadBlkNum * sizeof(block);

    for (u64 i = 0; i < offsetBytes; ++i) {
        destination[destinationByte + i] |= source[i] << shift;
        if (shift != 0 && destinationByte + i + 1 < payloadBytes) {
            destination[destinationByte + i + 1] |= source[i] >> (8 - shift);
        }
    }
    return payload;
}

void unpackPayloadSharesImpl(
    const std::vector<block> &payload,
    u64 itemNum,
    u64 payloadBlkNum,
    u64 tagBits,
    u64 offsetBits,
    std::vector<block> &tag,
    std::vector<block> &offset)
{
    if (tagBits > 128 || payload.size() != itemNum * payloadBlkNum ||
        payloadBlkNum != ceilDiv(tagBits + offsetBits, 128)) {
        throw std::invalid_argument("packed payload share sizes do not match");
    }

    const u64 offsetBlkNum = ceilDiv(offsetBits, 128);
    const u64 offsetBytes = ceilDiv(offsetBits, 8);
    const u64 payloadBytes = payloadBlkNum * sizeof(block);
    const u64 sourceByte = tagBits / 8;
    const u64 shift = tagBits % 8;
    tag.resize(itemNum);
    offset.assign(itemNum * offsetBlkNum, ZeroBlock);

    for (u64 item = 0; item < itemNum; ++item) {
        // ssPEQT reads only the low tagBits from this first block.
        tag[item] = payload[item * payloadBlkNum];
        const auto *source = reinterpret_cast<const u8 *>(&payload[item * payloadBlkNum]);
        auto *destination = reinterpret_cast<u8 *>(&offset[item * offsetBlkNum]);
        for (u64 i = 0; i < offsetBytes; ++i) {
            destination[i] = source[sourceByte + i] >> shift;
            if (shift != 0 && sourceByte + i + 1 < payloadBytes) {
                destination[i] |= source[sourceByte + i + 1] << (8 - shift);
            }
        }
        if (offsetBits % 8 != 0) {
            destination[offsetBytes - 1] &= (u8(1) << (offsetBits % 8)) - 1;
        }
    }
}

BetaCircuit makeLInfinityFilteringCircuit(u64 d, u64 b)
{
    const u64 cellNum = u64(1) << d;
    const u64 offsetBits = d * b;
    const u64 stride = 1 + 2 * offsetBits;

    BetaCircuit circuit;
    BetaBundle input(cellNum * stride);
    BetaBundle output(cellNum);
    circuit.addInputBundle(input);
    circuit.addOutputBundle(output);

    BetaLibrary library;

    for (u64 z = 0; z < cellNum; ++z) {
        const u64 base = z * stride;
        std::vector<BetaWire> predicates;
        predicates.reserve(d + 1);
        predicates.push_back(input[base]);

        for (u64 k = 0; k < d; ++k) {
            BetaBundle offset(b);
            BetaBundle threshold(b);
            BetaBundle comparison(1);
            for (u64 bit = 0; bit < b; ++bit) {
                offset[bit] = input[base + 1 + k * b + bit];
                threshold[bit] = input[base + 1 + offsetBits + k * b + bit];
            }
            circuit.addTempWireBundle(comparison);
            library.greaterThanEq_build(circuit, threshold, offset, comparison, BetaLibrary::IntType::Unsigned, BetaLibrary::Optimized::Size);
            predicates.push_back(comparison[0]);
        }

        while (predicates.size() > 1) {
            std::vector<BetaWire> nextLevel;
            nextLevel.reserve((predicates.size() + 1) / 2);
            for (u64 i = 0; i < predicates.size(); i += 2) {
                if (i + 1 == predicates.size()) {
                    nextLevel.push_back(predicates[i]);
                } else {
                    BetaWire combined;
                    circuit.addTempWire(combined);
                    circuit.addGate(predicates[i], predicates[i + 1], GateType::And, combined);
                    nextLevel.push_back(combined);
                }
            }
            predicates = std::move(nextLevel);
        }
        circuit.addCopy(predicates.front(), output[z]);
    }
    circuit.levelByAndDepth();
    return circuit;
}

u64 checkedDistanceLimit(u64 d, u64 delta, u64 p)
{
    unsigned __int128 radiusPower = delta;
    if (p == 2) {
        radiusPower *= delta;
    }
    if (radiusPower > std::numeric_limits<u64>::max() / d) {
        throw std::invalid_argument("L_p distance accumulator exceeds the supported 64-bit circuit width");
    }
    return static_cast<u64>(radiusPower * d);
}


u64 smallRingMask(u64 bits)
{
    return bits == 64 ? std::numeric_limits<u64>::max() : (u64(1) << bits) - 1;
}

u64 lpArithmeticRingBits(u64 d, u64 delta, u64 p)
{
    const unsigned __int128 maximumCoordinateDistance = delta;
    const unsigned __int128 maximumDistance = p == 1
        ? maximumCoordinateDistance * d
        : maximumCoordinateDistance * maximumCoordinateDistance * d;

    unsigned __int128 capacity = 1;
    u64 magnitudeBits = 0;
    while (capacity <= maximumDistance) {
        capacity <<= 1;
        ++magnitudeBits;
    }

    const u64 signedBits = magnitudeBits + 1;
    // Cheetah's radix-4 comparison tree requires at least four digits;
    // an 8-bit ring has only two and makes its triple schedule degenerate.
    const u64 alignedBits = std::max<u64>(16, ceilDiv(signedBits, 8) * 8);
    if (alignedBits > 64) {
        throw std::invalid_argument("L_p arithmetic ring exceeds 64 bits");
    }
    return alignedBits;
}

BetaBundle subtractRipple(
    BetaCircuit &circuit,
    const BetaBundle &lhs,
    const BetaBundle &rhs,
    BetaWire zeroWire,
    BetaWire *finalBorrow = nullptr)
{
    if (lhs.size() != rhs.size() || lhs.size() == 0) {
        throw std::invalid_argument("ripple subtractor requires non-empty equally sized words");
    }

    BetaBundle difference(lhs.size());
    circuit.addTempWireBundle(difference);
    BetaWire borrow = zeroWire;

    for (u64 bit = 0; bit < lhs.size(); ++bit) {
        BetaWire lhsXorRhs;
        circuit.addTempWire(lhsXorRhs);
        circuit.addGate(lhs[bit], rhs[bit], GateType::Xor, lhsXorRhs);
        circuit.addGate(lhsXorRhs, borrow, GateType::Xor, difference[bit]);

        if (bit + 1 != lhs.size() || finalBorrow != nullptr) {
            // borrow' = rhs XOR ((lhs == rhs) AND (rhs XOR borrow)).
            BetaWire equal;
            BetaWire rhsXorBorrow;
            BetaWire selected;
            BetaWire nextBorrow;
            circuit.addTempWire(equal);
            circuit.addTempWire(rhsXorBorrow);
            circuit.addTempWire(selected);
            circuit.addTempWire(nextBorrow);
            circuit.addGate(lhs[bit], rhs[bit], GateType::Nxor, equal);
            circuit.addGate(rhs[bit], borrow, GateType::Xor, rhsXorBorrow);
            circuit.addGate(equal, rhsXorBorrow, GateType::And, selected);
            circuit.addGate(rhs[bit], selected, GateType::Xor, nextBorrow);
            borrow = nextBorrow;
        }
    }
    if (finalBorrow != nullptr) {
        *finalBorrow = borrow;
    }
    return difference;
}

BetaBundle subtractPublicConstant(
    BetaCircuit &circuit,
    const BetaBundle &value,
    u64 constant,
    BetaWire zeroWire)
{
    BetaBundle constantWord(value.size());
    circuit.addTempWireBundle(constantWord);
    for (u64 bit = 0; bit < value.size(); ++bit) {
        circuit.addConst(constantWord[bit], (constant >> bit) & 1);
    }
    return subtractRipple(circuit, value, constantWord, zeroWire);
}

BetaBundle centerAtDelta(
    BetaCircuit &circuit,
    const BetaBundle &rho,
    u64 delta,
    BetaWire zeroWire)
{
    // For delta = 2^(b-1), subtraction modulo 2^b only toggles the MSB.
    // This is the common benchmark case and requires no nonlinear gates.
    if (rho.size() != 0 && delta == (u64(1) << (rho.size() - 1))) {
        BetaBundle centered(rho.size());
        circuit.addTempWireBundle(centered);
        for (u64 bit = 0; bit + 1 < rho.size(); ++bit) {
            circuit.addCopy(rho[bit], centered[bit]);
        }
        circuit.addInvert(rho[rho.size() - 1], centered[rho.size() - 1]);
        return centered;
    }
    return subtractPublicConstant(circuit, rho, delta, zeroWire);
}

BetaBundle absoluteTwosComplement(
    BetaCircuit &circuit,
    const BetaBundle &value,
    BetaWire zeroWire)
{
    if (value.size() == 0) {
        throw std::invalid_argument("absolute-value circuit requires a non-empty signed word");
    }
    if (value.size() == 1) {
        BetaBundle absolute(1);
        circuit.addTempWireBundle(absolute);
        circuit.addCopy(value[0], absolute[0]);
        return absolute;
    }

    BetaBundle absolute(value.size());
    circuit.addTempWireBundle(absolute);
    const BetaWire sign = value[value.size() - 1];
    BetaWire carry = sign;

    for (u64 bit = 0; bit < value.size(); ++bit) {
        BetaWire flipped;
        circuit.addTempWire(flipped);
        if (bit + 1 == value.size()) {
            circuit.addCopy(zeroWire, flipped);
        } else {
            circuit.addGate(value[bit], sign, GateType::Xor, flipped);
        }
        circuit.addGate(flipped, carry, GateType::Xor, absolute[bit]);

        if (bit + 1 != value.size()) {
            BetaWire nextCarry;
            circuit.addTempWire(nextCarry);
            circuit.addGate(flipped, carry, GateType::And, nextCarry);
            carry = nextCarry;
        }
    }
    return absolute;
}

BetaCircuit makeLpWordB2ACircuit(
    u64 cellNum,
    u64 d,
    u64 b,
    u64 delta,
    u64 ringBits)
{
    if (b == 0 || b > ringBits) {
        throw std::invalid_argument("L_p Boolean word does not fit the arithmetic ring");
    }
    const u64 wordsPerRow = cellNum * d;
    const u64 stride = 2 * b + ringBits;
    const u64 wordInputBase = cellNum;
    const u64 maskedOutputBits = wordsPerRow * ringBits;
    BetaCircuit circuit;
    BetaBundle input(wordInputBase + wordsPerRow * stride + 1);
    BetaBundle output(maskedOutputBits + cellNum);
    circuit.addInputBundle(input);
    circuit.addOutputBundle(output);
    const BetaWire zeroWire = input[wordInputBase + wordsPerRow * stride];

    for (u64 cellIndex = 0; cellIndex < cellNum; ++cellIndex) {
        std::vector<BetaWire> validityPredicates;
        validityPredicates.reserve(d + 1);
        validityPredicates.push_back(input[cellIndex]);

        for (u64 k = 0; k < d; ++k) {
            const u64 word = cellIndex * d + k;
            const u64 base = wordInputBase + word * stride;
            BetaBundle receiverOffset(b);
            BetaBundle senderThreshold(b);
            BetaBundle senderMask(ringBits);
            BetaBundle maskedOutput(ringBits);
            for (u64 bit = 0; bit < b; ++bit) {
                receiverOffset[bit] = input[base + bit];
                senderThreshold[bit] = input[base + b + bit];
            }
            for (u64 bit = 0; bit < ringBits; ++bit) {
                senderMask[bit] = input[base + 2 * b + bit];
                maskedOutput[bit] = output[word * ringBits + bit];
            }

            BetaWire finalBorrow;
            const auto rho = subtractRipple(
                circuit,
                senderThreshold,
                receiverOffset,
                zeroWire,
                &finalBorrow);
            BetaWire noBorrow;
            circuit.addTempWire(noBorrow);
            circuit.addInvert(finalBorrow, noBorrow);
            validityPredicates.push_back(noBorrow);

            const auto centered = centerAtDelta(circuit, rho, delta, zeroWire);
            const auto absoluteDifference =
                absoluteTwosComplement(circuit, centered, zeroWire);

            BetaBundle extendedAbsolute(ringBits);
            circuit.addTempWireBundle(extendedAbsolute);
            for (u64 bit = 0; bit < ringBits; ++bit) {
                if (bit < b) {
                    circuit.addCopy(absoluteDifference[bit], extendedAbsolute[bit]);
                } else {
                    circuit.addCopy(zeroWire, extendedAbsolute[bit]);
                }
            }
            const auto maskedDifference =
                subtractRipple(circuit, extendedAbsolute, senderMask, zeroWire);
            circuit.addCopy(maskedDifference, maskedOutput);
        }

        while (validityPredicates.size() > 1) {
            std::vector<BetaWire> nextLevel;
            nextLevel.reserve((validityPredicates.size() + 1) / 2);
            for (u64 i = 0; i < validityPredicates.size(); i += 2) {
                if (i + 1 == validityPredicates.size()) {
                    nextLevel.push_back(validityPredicates[i]);
                } else {
                    BetaWire combined;
                    circuit.addTempWire(combined);
                    circuit.addGate(
                        validityPredicates[i],
                        validityPredicates[i + 1],
                        GateType::And,
                        combined);
                    nextLevel.push_back(combined);
                }
            }
            validityPredicates = std::move(nextLevel);
        }
        circuit.addCopy(
            validityPredicates.front(),
            output[maskedOutputBits + cellIndex]);
    }

    circuit.levelByAndDepth();
    return circuit;
}

void runLpWordB2A(
    u32 partyIdx,
    u64 n,
    u64 d,
    u64 b,
    u64 delta,
    u64 ringBits,
    const BitVector &mu,
    const std::vector<block> &offset,
    u64 offsetBlkNum,
    const std::vector<u64> &senderDistanceMetadata,
    const std::vector<u8> &flip,
    std::vector<u64> &absoluteShares,
    std::vector<u8> &validityShares,
    coproto::Socket &socket)
{
    const u64 cellNum = u64(1) << d;
    const u64 candidateCount = n * cellNum;
    const u64 wordsPerRow = cellNum * d;
    const u64 wordCount = candidateCount * d;
    const u64 stride = 2 * b + ringBits;
    const u64 wordInputBase = cellNum;
    const u64 inputBits = wordInputBase + wordsPerRow * stride + 1;
    const u64 maskedOutputBits = wordsPerRow * ringBits;
    const u64 outputBits = maskedOutputBits + cellNum;
    const u64 ringMask = smallRingMask(ringBits);

    oc::Matrix<u8> input(n, ceilDiv(inputBits, 8));
    std::memset(input.data(), 0, input.size());
    std::vector<u64> masks(wordCount, 0);
    if (partyIdx == 1) {
        PRNG maskPrng(sysRandomSeed());
        for (auto &mask : masks) {
            mask = maskPrng.get<u64>() & ringMask;
        }
    }

    for (u64 candidate = 0; candidate < candidateCount; ++candidate) {
        const u64 row = candidate / cellNum;
        const u64 cellIndex = candidate % cellNum;
        setMatrixBit(input, row, cellIndex, mu[candidate]);
        for (u64 k = 0; k < d; ++k) {
            const u64 localWord = cellIndex * d + k;
            const u64 globalWord = candidate * d + k;
            const u64 base = wordInputBase + localWord * stride;
            const bool invert = partyIdx == 1 && flip[globalWord];

            for (u64 bit = 0; bit < b; ++bit) {
                const u64 packedBit = k * b + bit;
                bool offsetBit = getBlockBit(
                    offset[candidate * offsetBlkNum + packedBit / 128],
                    packedBit % 128);
                offsetBit ^= invert;
                setMatrixBit(input, row, base + bit, offsetBit);
            }

            if (partyIdx == 1) {
                for (u64 bit = 0; bit < b; ++bit) {
                    setMatrixBit(
                        input,
                        row,
                        base + b + bit,
                        (senderDistanceMetadata[globalWord] >> bit) & 1);
                }
                for (u64 bit = 0; bit < ringBits; ++bit) {
                    setMatrixBit(
                        input,
                        row,
                        base + 2 * b + bit,
                        (masks[globalWord] >> bit) & 1);
                }
            }
        }
    }

    auto circuit = makeLpWordB2ACircuit(cellNum, d, b, delta, ringBits);
    PRNG gmwPrng(sysRandomSeed());
    volePSI::Gmw gmw;
    gmw.init(n, circuit, 1, partyIdx, gmwPrng.get());
    if (partyIdx == 1) {
        gmw.setInput(0, input);
    } else {
        gmw.implSetInput(0, input, input.cols());
    }
    coproto::sync_wait(gmw.run(socket));

    oc::Matrix<u8> output(n, ceilDiv(outputBits, 8));
    std::memset(output.data(), 0, output.size());
    gmw.getOutput(0, output);

    absoluteShares.assign(wordCount, 0);
    const u64 maskedOutputBytes = maskedOutputBits / 8;
    // Eight-byte padding protects the legacy coproto logger on tiny batches.
    if (partyIdx == 1) {
        std::vector<u8> outputShare(roundUpTo(n * maskedOutputBytes, 8));
        for (u64 row = 0; row < n; ++row) {
            for (u64 byte = 0; byte < maskedOutputBytes; ++byte) {
                outputShare[row * maskedOutputBytes + byte] = output(row, byte);
            }
        }
        sendBytes(socket, outputShare);
        absoluteShares = std::move(masks);
    } else {
        std::vector<u8> senderOutput(roundUpTo(n * maskedOutputBytes, 8));
        recvBytes(socket, senderOutput);
        for (u64 row = 0; row < n; ++row) {
            for (u64 byte = 0; byte < maskedOutputBytes; ++byte) {
                output(row, byte) ^= senderOutput[row * maskedOutputBytes + byte];
            }
        }
        for (u64 candidate = 0; candidate < candidateCount; ++candidate) {
            const u64 row = candidate / cellNum;
            const u64 cellIndex = candidate % cellNum;
            for (u64 k = 0; k < d; ++k) {
                const u64 localWord = cellIndex * d + k;
                const u64 globalWord = candidate * d + k;
                u64 maskedValue = 0;
                for (u64 bit = 0; bit < ringBits; ++bit) {
                    maskedValue |= u64(getMatrixBit(
                        output,
                        row,
                        localWord * ringBits + bit)) << bit;
                }
                absoluteShares[globalWord] = maskedValue & ringMask;
            }
        }
    }

    validityShares.resize(candidateCount);
    for (u64 candidate = 0; candidate < candidateCount; ++candidate) {
        const u64 row = candidate / cellNum;
        const u64 cellIndex = candidate % cellNum;
        validityShares[candidate] = getMatrixBit(
            output,
            row,
            maskedOutputBits + cellIndex);
    }
}

void runLpArithmeticDistance(
    u32 partyIdx,
    u64 candidateCount,
    u64 d,
    u64 p,
    u64 delta,
    u64 ringBits,
    std::vector<u64> absoluteShares,
    std::vector<u8> &distanceShares,
    coproto::Socket &socket)
{
    const u64 ringMask = smallRingMask(ringBits);
    const u64 wordCount = candidateCount * d;
    if (absoluteShares.size() != wordCount) {
        throw std::invalid_argument("L_p arithmetic share size mismatch");
    }

    if (p == 2) {
        std::vector<u64> crossTerms(wordCount, 0);
        if (partyIdx == 1) {
            MulSender multiplier(wordCount, &socket, ringBits);
            multiplier.mul(absoluteShares, crossTerms);
        } else {
            MulRecver multiplier(wordCount, &socket, ringBits);
            multiplier.mul(absoluteShares, crossTerms);
        }
        for (u64 word = 0; word < wordCount; ++word) {
            const unsigned __int128 localSquare =
                static_cast<unsigned __int128>(absoluteShares[word]) *
                absoluteShares[word];
            absoluteShares[word] =
                (static_cast<u64>(localSquare) + 2 * crossTerms[word]) & ringMask;
        }
    }

    std::vector<u64> comparisonInputs(candidateCount, 0);
    const u64 threshold = p == 1 ? delta : delta * delta;
    for (u64 candidate = 0; candidate < candidateCount; ++candidate) {
        u64 distanceShare = 0;
        for (u64 k = 0; k < d; ++k) {
            distanceShare =
                (distanceShare + absoluteShares[candidate * d + k]) & ringMask;
        }
        comparisonInputs[candidate] = partyIdx == 1
            ? (threshold - distanceShare) & ringMask
            : (u64(0) - distanceShare) & ringMask;
    }

    distanceShares.assign(candidateCount, 0);
    if (partyIdx == 1) {
        MillionaireProtocolSender comparator(candidateCount, ringBits);
        comparator.drelu(distanceShares.data(), comparisonInputs.data(), socket);
    } else {
        MillionaireProtocolRecver comparator(candidateCount, ringBits);
        comparator.drelu(distanceShares.data(), comparisonInputs.data(), socket);
    }
}

void runLpHybridFiltering(
    u32 partyIdx,
    u64 n,
    u64 d,
    u64 b,
    u64 p,
    u64 delta,
    const BitVector &mu,
    const std::vector<block> &offset,
    u64 offsetBlkNum,
    const std::vector<u64> &senderDistanceMetadata,
    const std::vector<u8> &flip,
    BitVector &res,
    coproto::Socket &socket)
{
    const u64 candidateCount = n * (u64(1) << d);
    const u64 ringBits = lpArithmeticRingBits(d, delta, p);

    std::vector<u64> absoluteShares;
    std::vector<u8> validityShares;
    runLpWordB2A(
        partyIdx,
        n,
        d,
        b,
        delta,
        ringBits,
        mu,
        offset,
        offsetBlkNum,
        senderDistanceMetadata,
        flip,
        absoluteShares,
        validityShares,
        socket);

    std::vector<u8> distanceShares;
    runLpArithmeticDistance(
        partyIdx,
        candidateCount,
        d,
        p,
        delta,
        ringBits,
        std::move(absoluteShares),
        distanceShares,
        socket);

    std::vector<u8> matchShares;
    if (partyIdx == 1) {
        AndSender finalAnd(candidateCount, &socket);
        finalAnd.andBits(validityShares, distanceShares, matchShares);
    } else {
        AndRecver finalAnd(candidateCount, &socket);
        finalAnd.andBits(validityShares, distanceShares, matchShares);
    }

    res.resize(candidateCount);
    for (u64 i = 0; i < candidateCount; ++i) {
        res[i] = matchShares[i] & 1;
    }
}

void runOffsetFilterImpl(
    u32 partyIdx,
    u64 n,
    u64 d,
    u64 b,
    u64 p,
    u64 delta,
    const BitVector &mu,
    const std::vector<block> &offset,
    u64 offsetBlkNum,
    const std::vector<u64> &senderDistanceMetadata,
    const std::vector<u8> &flip,
    BitVector &res,
    coproto::Socket &socket)
{
    if (p > 2 || delta == 0) {
        throw std::invalid_argument("offset filtering supports only L_infinity, L1, and L2");
    }
    const u64 cellNum = u64(1) << d;
    const u64 M = n * cellNum;

    if (mu.size() != M || offset.size() != M * offsetBlkNum) {
        throw std::invalid_argument("offset filtering share sizes do not match");
    }
    if (partyIdx == 1 && senderDistanceMetadata.size() != M * d) {
        throw std::invalid_argument("sender filtering metadata sizes do not match");
    }
    if (partyIdx == 1 && flip.size() != M * d) {
        throw std::invalid_argument("sender filtering flip metadata size does not match");
    }
    if (p != 0) {
        checkedDistanceLimit(d, delta, p);
    }
    if (p != 0) {
        runLpHybridFiltering(
            partyIdx,
            n,
            d,
            b,
            p,
            delta,
            mu,
            offset,
            offsetBlkNum,
            senderDistanceMetadata,
            flip,
            res,
            socket);
        return;
    }

    const u64 coordinateVectorBits = d * b;
    const u64 stride = 1 + 2 * coordinateVectorBits;
    const u64 inputBits = cellNum * stride;

    oc::Matrix<u8> input(n, ceilDiv(inputBits, 8));
    std::memset(input.data(), 0, input.size());
    for (u64 cIdx = 0; cIdx < M; ++cIdx) {
        const u64 row = cIdx / cellNum;
        const u64 z = cIdx % cellNum;
        const u64 base = z * stride;
        setMatrixBit(input, row, base, mu[cIdx]);

        for (u64 k = 0; k < d; ++k) {
            const bool invert = partyIdx == 1 && flip[cIdx * d + k];
            const u64 senderValue = partyIdx == 1 ? senderDistanceMetadata[cIdx * d + k] : 0;
            for (u64 bit = 0; bit < b; ++bit) {
                const u64 packedBit = k * b + bit;
                bool offsetBit = getBlockBit(
                    offset[cIdx * offsetBlkNum + packedBit / 128], packedBit % 128);
                offsetBit ^= invert;
                const u64 coordinateBit = k * b + bit;
                setMatrixBit(input, row, base + 1 + coordinateBit, offsetBit);
                setMatrixBit(input, row, base + 1 + coordinateVectorBits + coordinateBit, (senderValue >> bit) & 1);
            }
        }
    }

    auto circuit = makeLInfinityFilteringCircuit(d, b);
    PRNG prng(sysRandomSeed());
    volePSI::Gmw gmw;
    gmw.init(n, circuit, 1, partyIdx, prng.get());
    if (partyIdx == 1) {
        gmw.setInput(0, input);
    } else {
        gmw.implSetInput(0, input, input.cols());
    }
    coproto::sync_wait(gmw.run(socket));

    oc::Matrix<u8> output(n, ceilDiv(cellNum, 8));
    std::memset(output.data(), 0, output.size());
    gmw.getOutput(0, output);
    res.resize(M);
    for (u64 cIdx = 0; cIdx < M; ++cIdx) {
        const u64 row = cIdx / cellNum;
        const u64 z = cIdx % cellNum;
        res[cIdx] = getMatrixBit(output, row, z);
    }
}


} // namespace

OffsetFilter::OffsetFilter(const FpsiConfig &config)
    : mNum(config.n), mDimension(config.dimension), mDelta(config.delta), mMetric(config.metric)
{
    if (config.dimension == 0 || config.dimension >= 63 || config.delta <= 0
        || config.metric < 0 || config.metric > 2) {
        throw std::invalid_argument("offset filtering requires positive dimension/delta and metric 0, 1, or 2");
    }
    mOffsetWidth = std::bit_width(2 * mDelta - 1);
    mOffsetBlocks = ceilDiv(offsetBits(), 128);
    const u64 cells = u64(1) << mDimension;
    mCandidateCount = checkedProduct(mNum, cells);
    checkedProduct(mCandidateCount, mDimension);
    checkedProduct(mCandidateCount, mOffsetBlocks);
    u64 ringBits = 0;
    if (mMetric != 0) {
        checkedDistanceLimit(mDimension, mDelta, mMetric);
        ringBits = lpArithmeticRingBits(mDimension, mDelta, mMetric);
    }
    const u64 words = checkedProduct(cells, mDimension);
    const u64 inputBits = mMetric == 0 ? checkedProduct(cells, 1 + 2 * offsetBits())
        : checkedProduct(words, 2 * mOffsetWidth + ringBits) + cells + 1;
    if (inputBits > std::numeric_limits<u32>::max()) {
        throw std::length_error("offset circuit input exceeds its wire index range");
    }
    checkedProduct(mNum, ceilDiv(inputBits, 8));
    if (mMetric != 0 && mCandidateCount > static_cast<u64>(std::numeric_limits<int>::max()) / 32 - 127) {
        // Cmp uses signed int products for at most 32 triples per comparison.
        throw std::length_error("offset comparison batch exceeds its triple count range");
    }
}

u64 OffsetFilter::payloadBlockCount(u64 tagBits) const
{
    if (tagBits == 0 || tagBits > 128) {
        throw std::invalid_argument("offset payload tags require 1 to 128 bits");
    }
    return ceilDiv(tagBits + offsetBits(), 128);
}

block OffsetFilter::payloadKey(std::span<const u64> cellId, u64 chunk)
{
    // Preserve FPSI-Cell's payload domain ("FPSI2PCP").
    return blake3_hash(cellId, 0x4650534932504350ULL, chunk);
}

std::vector<block> OffsetFilter::packPayload(
    std::span<const u64> point, std::span<const u64> cellId, u64 tagBits) const
{
    const u64 blocks = payloadBlockCount(tagBits);
    if (point.size() != mDimension || cellId.size() != mDimension) {
        throw std::invalid_argument("offset payload point/cell dimension mismatch");
    }
    const u64 cellSize = 2 * mDelta;
    for (u64 k = 0; k < mDimension; ++k) {
        // Division also avoids overflow in cellId[k] * cellSize.
        if (point[k] / cellSize != cellId[k]) {
            throw std::invalid_argument("offset payload point is outside its cell");
        }
    }
    return packPayloadImpl(point, cellId, cellSize, mOffsetWidth, tagBits, blocks);
}

void OffsetFilter::unpackPayloadShares(const std::vector<block> &payload, u64 tagBits,
    std::vector<block> &tags, std::vector<block> &offsets) const
{
    const u64 blocks = payloadBlockCount(tagBits);
    if (&payload == &tags || &payload == &offsets || &tags == &offsets) {
        throw std::invalid_argument("offset payload input/output vectors must be distinct");
    }
    if (payload.size() != checkedProduct(mCandidateCount, blocks)) {
        throw std::invalid_argument("offset payload candidate count mismatch");
    }
    unpackPayloadSharesImpl(payload, mCandidateCount, blocks, tagBits, offsetBits(), tags, offsets);
}

void OffsetFilter::run(u32 partyIdx, const BitVector &mu, const std::vector<block> &offsets,
    const std::vector<u64> &senderThresholds, const std::vector<u8> &flip,
    BitVector &result, coproto::Socket &socket) const
{
    if (partyIdx > 1 || mu.size() != mCandidateCount
        || offsets.size() != mCandidateCount * mOffsetBlocks) {
        throw std::invalid_argument("offset filtering party or share sizes do not match");
    }
    if (partyIdx == 1) {
        const u64 words = mCandidateCount * mDimension;
        if (senderThresholds.size() != words || flip.size() != words) {
            throw std::invalid_argument("offset sender metadata size mismatch");
        }
        const u64 mask = smallRingMask(mOffsetWidth);
        for (u64 i = 0; i < words; ++i) {
            if (flip[i] > 1 || (senderThresholds[i] & ~mask) != 0) {
                throw std::invalid_argument("offset sender threshold or flip is out of range");
            }
        }
    } else if (!senderThresholds.empty() || !flip.empty()) {
        throw std::invalid_argument("offset receiver must not supply sender metadata");
    }
    if (mNum == 0) {
        result.resize(0);
        return;
    }
    runOffsetFilterImpl(partyIdx, mNum, mDimension, mOffsetWidth, mMetric, mDelta,
        mu, offsets, mOffsetBlocks, senderThresholds, flip, result, socket);
}

} // namespace fpsi
