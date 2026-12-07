#include <coproto/Socket/AsioSocket.h>
#include <iostream>
#include <exception>
#include <stdexcept>
#include <string_view>
#include "B2a.h"
#include "Cmp.h"
#include "Common.h"
#include "cryptoTools/Common/CLP.h"
#include "Fpsi.h"

bool LOG = false;

namespace {

void printHelp(const char *program)
{
    std::cout
        << "usage: " << program << " [options]\n\n"
        << "options:\n"
        << "  -type <0|1>        protocol: 0 = one-sided (default), 1 = two-sided\n"
        << "  -p <0|1|2>         metric: 0 = linf (default), 1 = l1, 2 = l2\n"
        << "  -assumption <0|1>  one-sided assumption: 0 = unique cell (default), 1 = unique block\n"
        << "  -prefix            enable prefix optimization; delta must be a power of two\n"
        << "  -offset            cell-offset ssFMat (receiver-sided unique cell, p = 0/1/2)\n"
        << "  -ca                with -offset, output only the distinct sender match count\n"
        << "  -sp                sender-private FPSI via cell-offset ssFMat (p = 0/1/2)\n"
        << "  -sender            use the sender-sided one-sided protocol\n"
        << "  -n <integer>       input set size\n"
        << "  -nn <integer>      log2 input set size (default: 10)\n"
        << "  -d <integer>       dimension (default: 2)\n"
        << "  -delta <integer>   distance threshold (default: 2)\n"
        << "  -inter <integer>   planted intersection size\n"
        << "  -try <integer>     number of benchmark runs (default: 1)\n"
        << "  -v <0|1>           verbose output (default: 0)\n"
        << "  -h, --help         show this help and exit\n";
}

bool helpRequested(int argc, char **argv)
{
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "-h" || arg == "--help" || arg == "-help") {
            return true;
        }
    }
    return false;
}

void runOneSidedSender(const FpsiConfig &config, int assumption, bool prefix)
{
    if (assumption != 0) {
        return;
    }

    if (prefix) {
        if (config.metric == 0) {
            fuzzyPsiUniqueCellSenderPxL0(config);
        }
        return;
    }

    if (config.metric == 0) {
        fuzzyPsiUniqueCellSenderL0(config);
    } else {
        fuzzyPsiUniqueCellSenderLp(config);
    }
}

void runOneSidedReceiver(
    const FpsiConfig &config,
    int assumption,
    bool prefix)
{
    if (assumption == 0) {
        if (config.metric == 0) {
            prefix ? fuzzyPsiUniqueCellPxL0(config) : fuzzyPsiUniqueCellL0(config);
        } else {
            if (prefix) {
                fuzzyPsiUniqueCellPxLp(config);
            } else {
                fuzzyPsiUniqueCellLp(config);
            }
        }
        return;
    }

    if (assumption == 1) {
        if (config.metric == 0) {
            prefix ? fuzzyPsiUniqueBlockPxL0(config) : fuzzyPsiUniqueBlockL0(config);
        } else {
            prefix ? fuzzyPsiUniqueBlockPxAugLp(config) : fuzzyPsiUniqueBlockLp(config);
        }
    }
}

void runTwoSided(const FpsiConfig &config, bool prefix)
{
    if (config.metric == 0) {
        prefix ? fuzzyPsiPrefixL0(config) : fuzzyPsiL0(config);
    } else {
        prefix ? fuzzyPsiPrefixLp(config) : fuzzyPsiLp(config);
    }
}

} // namespace

int runCommandLine(int argc, char **argv)
{
    if (helpRequested(argc, argv)) {
        printHelp(argv[0]);
        return 0;
    }

    oc::CLP cmd(argc, argv);
    const auto config = FpsiConfig::fromCommandLine(cmd);

    // Protocol parameters:
    //   type       : 0 = one-sided, 1 = two-sided
    //   p          : 0 = L_infinity, non-zero = L_p
    //   sender     : use the sender-sided one-sided protocol
    //   assumption : 0 = unique cell (2delta), 1 = unique block (4delta), only for one-sided
    //   prefix     : enable prefix optimization
    const int type = cmd.getOr("type", 0);
    const int assumption = cmd.getOr("assumption", 0);
    const bool prefix = cmd.isSet("prefix");
    const bool sender = cmd.isSet("sender");
    const bool offset = cmd.isSet("offset");
    const bool cardinality = cmd.isSet("ca");
    const bool sp = cmd.isSet("sp");
    LOG = config.verbose;

    if (cmd.isSet("2pc") || cmd.isSet("2PC") || cmd.isSet("CA")) {
        throw std::invalid_argument("use -offset instead of -2pc and -ca instead of -CA");
    }
    if (sp && cardinality) {
        throw std::invalid_argument("-sp and -ca select different outputs and cannot be combined");
    }
    if (sp) {
        if (type != 0 || assumption != 0 || prefix || sender) {
            throw std::invalid_argument("-sp supports receiver-sided unique-cell FPSI: -type 0 -assumption 0, without -prefix or -sender");
        }
        fuzzyPsiSp(config);
        return 0;
    }
    if (cardinality && !offset) {
        throw std::invalid_argument("-ca currently requires -offset");
    }
    if (offset) {
        if (type != 0 || assumption != 0 || prefix || sender) {
            throw std::invalid_argument("-offset supports receiver-sided unique-cell FPSI: -type 0 -assumption 0, without -prefix or -sender");
        }
        cardinality ? fuzzyPsiOffsetCardinality(config) : fuzzyPsiOffset(config);
        return 0;
    }

    if (prefix && !isPowerOfTwo(config.delta)) {
        std::cerr << "error: '-delta' must be a power of two when '-prefix' is enabled\n";
        return 2;
    }

    if (type == 0) {
        if (sender) {
            runOneSidedSender(config, assumption, prefix);
        } else {
            runOneSidedReceiver(config, assumption, prefix);
        }
        return 0;
    }

    if (type == 1) {
        if (sender) {
            return 0;
        }
        runTwoSided(config, prefix);
    }

    return 0;
}

int main(int argc, char **argv)
{
    try {
        return runCommandLine(argc, argv);
    } catch (const std::exception &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 2;
    }
}
