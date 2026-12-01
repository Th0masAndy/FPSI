#pragma once

#include "secure-join/Prf/AltModPrf.h"
#include <algorithm>
#include <functional>
#include <stdexcept>

namespace fpsi {

// Preserve the fixed binary key used by FPSI's benchmark fixtures.
// A zero ternary offset reproduces the pre-offset PRF construction.
inline secJoin::AltModPrf::KeyType fixedPrfKey()
{
    return {{osuCrypto::block(0, 1), osuCrypto::block(0, 2),
             osuCrypto::block(0, 3), osuCrypto::block(0, 4)}, {}};
}

// Binary shares combine with XOR; ternary offsets combine modulo three.
inline secJoin::AltModPrf::KeyType complementaryPrfKeyShare(
    const secJoin::AltModPrf::KeyType& key,
    const secJoin::AltModPrf::KeyType& share)
{
    secJoin::AltModPrf::KeyType result{key.binary ^ share.binary, {}};
    for (std::size_t i = 0; i < result.offset.size(); ++i)
        result.offset[i] = (key.offset[i] + 3 - share.offset[i]) % 3;
    return result;
}

// FPSI's local PRF adapter. Large evaluations use bounded temporary memory.
class LocalPrf {
public:
    using KeyType = secJoin::AltModPrf::KeyType;
    using ExpansionMode = secJoin::AltModPrfExpansionMode;

    explicit LocalPrf(const KeyType &key, ExpansionMode mode = ExpansionMode::Linear)
        : mPrf(key)
    {
        mPrf.mInputExpansionMode = mode;
    }

    // Inputs and outputs must have equal sizes and may overlap.
    void eval(oc::span<oc::block> inputs, oc::span<oc::block> outputs)
    {
        if (inputs.size() != outputs.size()) {
            throw std::invalid_argument("LocalPrf input and output sizes must match");
        }
        if (inputs.empty()) {
            return;
        }

        // Keep the underlying PRF's five intermediate matrices near 16 MiB.
        // Inputs within this limit are evaluated in one batch.
        constexpr oc::u64 batchSize = 1ULL << 16;
        const auto less = std::less<const oc::block *>{};
        const bool backwards = less(inputs.data(), outputs.data())
            && less(outputs.data(), inputs.data() + inputs.size());

        for (oc::u64 remaining = inputs.size(); remaining != 0;) {
            const auto count = std::min<oc::u64>(remaining, batchSize);
            // Work backwards when an output batch could overwrite later input.
            const auto offset = backwards ? remaining - count : inputs.size() - remaining;
            mPrf.eval(inputs.subspan(offset, count), outputs.subspan(offset, count));
            remaining -= count;
        }
    }

    oc::block eval(oc::block input)
    {
        return mPrf.eval(input);
    }

private:
    secJoin::AltModPrf mPrf;
};

} // namespace fpsi
