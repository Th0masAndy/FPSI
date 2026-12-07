#include "BatchedRot.h"
#include <algorithm>
#include <array>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtSender.h>
#include <libOTe/TwoChooseOne/SoftSpokenOT/SoftSpokenMalOtExt.h>
#include <stdexcept>
#include <vector>

namespace fpsi {
using namespace oc;

void randomOtSendBits(u64 count, BitVector &zero, BitVector &one, PRNG &prng,
    coproto::Socket &socket, MultType multType, u32 numThreads, u64 batchSize)
{
    if (!batchSize) throw std::invalid_argument("random OT batch size is zero");
    zero.resize(count);
    one.resize(count);
    if (!count) return;

    std::vector<u64> seedCounts;
    u64 totalSeeds = 0;
    for (u64 offset = 0; offset < count;) {
        const u64 size = std::min(batchSize, count - offset);
        SilentOtExtSender ot;
        ot.mMultType = multType;
        ot.configure(size, 2, numThreads);
        seedCounts.push_back(ot.silentBaseOtCount());
        totalSeeds += seedCounts.back();
        offset += size;
    }

    // One setup/extension for all chunks, not one setup per chunk. The seed
    // pairs are independent random OTs for the receiver's required choices.
    SoftSpokenMalOtSender seeds;
    AlignedUnVector<std::array<block, 2>> base(totalSeeds);
    coproto::sync_wait(seeds.genBaseOts(prng, socket));
    coproto::sync_wait(seeds.send(base, prng, socket));

    u64 seedOffset = 0, batch = 0;
    for (u64 offset = 0; offset < count; ++batch) {
        const u64 size = std::min(batchSize, count - offset);
        SilentOtExtSender ot;
        ot.mMultType = multType;
        ot.configure(size, 2, numThreads);
        ot.setSilentBaseOts(span<const std::array<block, 2>>(base.data() + seedOffset, seedCounts[batch]));
        seedOffset += seedCounts[batch];
        std::vector<std::array<block, 2>> output(size);
        coproto::sync_wait(ot.silentSend(output, prng, socket));
        for (u64 i = 0; i < size; ++i) {
            zero[offset + i] = output[i][0].get<u8>(0) & 1;
            one[offset + i] = output[i][1].get<u8>(0) & 1;
        }
        offset += size;
    }
}

void randomOtReceiveBits(u64 count, BitVector &choices, BitVector &messages, PRNG &prng,
    coproto::Socket &socket, MultType multType, u32 numThreads, u64 batchSize)
{
    if (!batchSize) throw std::invalid_argument("random OT batch size is zero");
    choices.resize(count);
    messages.resize(count);
    if (!count) return;

    // Keep only a private PRNG seed per chunk, not every configured expander.
    // Replay it below to restore that chunk's sparse positions and choices.
    std::vector<block> choiceSeeds;
    BitVector baseChoices;
    for (u64 offset = 0; offset < count;) {
        const u64 size = std::min(batchSize, count - offset);
        SilentOtExtReceiver ot;
        ot.mMultType = multType;
        ot.configure(size, 2, numThreads);
        choiceSeeds.push_back(prng.get<block>());
        PRNG choicePrng(choiceSeeds.back());
        baseChoices.append(ot.sampleBaseChoiceBits(choicePrng));
        offset += size;
    }
    SoftSpokenMalOtReceiver seeds;
    AlignedUnVector<block> base(baseChoices.size());
    coproto::sync_wait(seeds.genBaseOts(prng, socket));
    coproto::sync_wait(seeds.receive(baseChoices, base, prng, socket));

    u64 seedOffset = 0, batch = 0;
    for (u64 offset = 0; offset < count; ++batch) {
        const u64 size = std::min(batchSize, count - offset);
        SilentOtExtReceiver ot;
        ot.mMultType = multType;
        ot.configure(size, 2, numThreads);
        PRNG choicePrng(choiceSeeds[batch]);
        const auto sampled = ot.sampleBaseChoiceBits(choicePrng);
        for (u64 i = 0; i < sampled.size(); ++i) {
            if (sampled[i] != baseChoices[seedOffset + i])
                throw std::runtime_error("Silent OT seed-choice replay mismatch");
        }
        ot.setSilentBaseOts(span<const block>(base.data() + seedOffset, sampled.size()));
        seedOffset += sampled.size();
        BitVector randomChoices(size);
        std::vector<block> output(size);
        coproto::sync_wait(ot.silentReceive(randomChoices, output, prng, socket, OTType::Random));
        for (u64 i = 0; i < size; ++i) {
            choices[offset + i] = randomChoices[i];
            messages[offset + i] = output[i].get<u8>(0) & 1;
        }
        offset += size;
    }
}
} // namespace fpsi
