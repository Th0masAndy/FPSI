#include "And.h"
#include "Cmp.h"
#include <algorithm>
#include <limits>
#include <stdexcept>

using namespace oc;

namespace {

template<typename Protocol>
void andBitsImpl(u64 num, coproto::Socket *socket, bool sender,
    const std::vector<u8> &lhs, const std::vector<u8> &rhs, std::vector<u8> &out)
{
    if (lhs.size() != num || rhs.size() != num) {
        throw std::invalid_argument("AND input size mismatch");
    }
    if (std::any_of(lhs.begin(), lhs.end(), [](u8 bit) { return bit > 1; })
        || std::any_of(rhs.begin(), rhs.end(), [](u8 bit) { return bit > 1; })) {
        throw std::invalid_argument("AND shares must contain only bits");
    }
    if (num == 0) {
        out.clear();
        return;
    }
    if (num > static_cast<u64>(std::numeric_limits<int>::max()) - 127) {
        throw std::length_error("AND batch exceeds the comparison helper's count range");
    }
    if (socket == nullptr) {
        throw std::invalid_argument("AND requires a socket for non-empty input");
    }
    const u64 numTriples = roundUpTo(num, 128);
    const u64 packedLen = numTriples / 8;
    std::vector<u8> x(numTriples, 0), y(numTriples, 0);
    std::copy(lhs.begin(), lhs.end(), x.begin());
    std::copy(rhs.begin(), rhs.end(), y.begin());

    PRNG prng(sysRandomSeed());
    SilentOtTriple tripleGen;
    tripleGen.init(sender, numTriples);
    coproto::sync_wait(tripleGen.genBaseOts(prng, *socket));
    std::vector<block> A(numTriples / 128), B(numTriples / 128), C(numTriples / 128);
    coproto::sync_wait(tripleGen.expand(A, B, C, prng, *socket));
    auto ai = reinterpret_cast<u8 *>(A.data());
    auto bi = reinterpret_cast<u8 *>(B.data());
    auto ci = reinterpret_cast<u8 *>(C.data());
    std::vector<u8> ei(packedLen), fi(packedLen), e(packedLen), f(packedLen);
    Protocol::AND_step_1(ei.data(), fi.data(), x.data(), y.data(), ai, bi, static_cast<int>(numTriples));
    coproto::sync_wait(socket->send(ei));
    coproto::sync_wait(socket->send(fi));
    coproto::sync_wait(socket->recv(e));
    coproto::sync_wait(socket->recv(f));
    for (u64 i = 0; i < packedLen; ++i) {
        e[i] ^= ei[i];
        f[i] ^= fi[i];
    }
    std::vector<u8> result(numTriples);
    Protocol::AND_step_2(result.data(), e.data(), f.data(), ei.data(), fi.data(), ai, bi, ci, static_cast<int>(numTriples));
    out.assign(result.begin(), result.begin() + num);
}

} // namespace

AndSender::AndSender(u64 num, coproto::Socket *socket) : mNum(num), mSocket(socket) {}
AndRecver::AndRecver(u64 num, coproto::Socket *socket) : mNum(num), mSocket(socket) {}

void AndSender::andBits(const std::vector<u8> &lhs, const std::vector<u8> &rhs, std::vector<u8> &out)
{
    andBitsImpl<MillionaireProtocolSender>(mNum, mSocket, true, lhs, rhs, out);
}

void AndRecver::andBits(const std::vector<u8> &lhs, const std::vector<u8> &rhs, std::vector<u8> &out)
{
    andBitsImpl<MillionaireProtocolRecver>(mNum, mSocket, false, lhs, rhs, out);
}
