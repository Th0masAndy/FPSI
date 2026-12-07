#include "FpsiConfig.h"
#include <stdexcept>

FpsiConfig FpsiConfig::fromCommandLine(const oc::CLP &cmd)
{
    oc::u64 n;
    if (cmd.isSet("n")) {
        n = cmd.get<oc::u64>("n");
    } else {
        const int exponent = cmd.getOr("nn", 10);
        if (exponent < 0 || exponent >= 64) {
            throw std::invalid_argument("nn must be between 0 and 63");
        }
        n = oc::u64(1) << exponent;
    }
    return {
        .n = n,
        .dimension = cmd.getOr("d", std::size_t { 2 }),
        .delta = cmd.getOr("delta", 2),
        .metric = cmd.getOr("p", 0),
        .intersectionSize = cmd.getOr("inter", 4ull),
        .trials = cmd.getOr("try", 1),
        .verbose = cmd.getOr("v", 0) != 0,
    };
}
