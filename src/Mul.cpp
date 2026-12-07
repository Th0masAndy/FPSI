#include "Mul.h"
#include <cstddef>
#include <limits>
#include <stdexcept>
#include <thread>
#include <vector>
#include "Common.h"
#include "Util.h"

using namespace osuCrypto;

namespace {

u64 correctionBytesPerValue(int bitsLen)
{
    // Sum ceil((bitsLen - shift) / 8) over all OT choices.
    const u64 bytes = bitsLen / 8;
    return (bytes + 1) * (4 * bytes + bitsLen % 8);
}

void validateParameters(u64 num, int bitsLen)
{
    if (bitsLen < 1 || bitsLen > 64) {
        throw std::invalid_argument("multiplication ring width must be between 1 and 64 bits");
    }
    if (num > std::vector<std::array<block, 2>>().max_size() / bitsLen
        || num > std::vector<u8>().max_size() / correctionBytesPerValue(bitsLen)) {
        throw std::length_error("multiplication count exceeds buffer limits");
    }
}

void validateSizes(u64 num, const std::vector<u64> &in, const std::vector<u64> &out)
{
    if (in.size() != num || out.size() != num) {
        throw std::invalid_argument("multiplication input/output size mismatch");
    }
}

template<typename Ot>
void configureOt(Ot &ot, u64 count)
{
    if (count != 0 && !ot.isConfigured()) {
        // Silent OT clears its configuration after expansion. Preserve the
        // existing configure-then-select sequence on subsequent calls too.
        ot.mMultType = DefaultMultType;
        ot.configure(count);
        ot.mMultType = type;
    }
}

u64 ringMask(int bitsLen)
{
    return std::numeric_limits<u64>::max() >> (64 - bitsLen);
}

} // namespace

MulSender::MulSender(uint64_t num_, coproto::Socket *socket_, int bitsLen_)
    : num(num_), bitsLen(bitsLen_), socket(socket_)
{
    validateParameters(num, bitsLen);
    send = new osuCrypto::SilentOtExtSender();
    configureOt(*send, num * bitsLen);

    prng = new PRNG(ZeroBlock);
}

MulSender::~MulSender()
{
    delete send;
    delete prng;
}

void MulSender::mul(std::vector<uint64_t> &in, std::vector<uint64_t> &out)
{
    validateSizes(num, in, out);
    if (num == 0) {
        return;
    }
    const auto currComm = socket->bytesReceived() + socket->bytesSent();
    configureOt(*send, num * bitsLen);
    coproto::sync_wait(send->genSilentBaseOts(*prng, *socket));

    const u64 numOts = num * bitsLen;
    const u64 mask = ringMask(bitsLen);
    std::vector<std::array<block, 2>> messages(numOts);
    coproto::sync_wait(send->send(messages, *prng, *socket));

    // Legacy coproto logging reads eight bytes even from the final short chunk.
    std::vector<u8> compressedBits(roundUpTo(correctionBytesPerValue(bitsLen) * num, 8));
    u64 offset = 0;
    for (u64 i = 0; i < num; ++i) {
        const u64 input = in[i];
        for (int shift = 0; shift < bitsLen; ++shift) {
            const u64 idx = i * bitsLen + shift;
            const u64 pad = low(messages[idx][0]);
            const u64 correction = (low(messages[idx][1]) ^ (pad + input)) & (mask >> shift);
            const int byteCount = (bitsLen - shift + 7) / 8;
            for (int j = 0; j < byteCount; ++j) {
                compressedBits[offset++] = static_cast<u8>(correction >> (8 * j));
            }
            out[i] -= pad << shift;
        }
        out[i] &= mask;
    }

    sendBytes(*socket, compressedBits);

    const auto endComm = socket->bytesReceived() + socket->bytesSent();
    if (LOG) {
        std::cout << "mul comm: " << (endComm - currComm) / 1024.0 / 1024.0 << " MB " << std::endl;
    }
}

MulRecver::MulRecver(uint64_t num_, coproto::Socket *socket_, int bitsLen_)
    : num(num_), bitsLen(bitsLen_), socket(socket_)
{
    validateParameters(num, bitsLen);
    recv = new osuCrypto::SilentOtExtReceiver();
    configureOt(*recv, num * bitsLen);

    prng = new PRNG(OneBlock);
}

MulRecver::~MulRecver()
{
    delete recv;
    delete prng;
}

void MulRecver::mul(std::vector<uint64_t> &in, std::vector<uint64_t> &out)
{
    validateSizes(num, in, out);
    if (num == 0) {
        return;
    }
    configureOt(*recv, num * bitsLen);
    coproto::sync_wait(recv->genSilentBaseOts(*prng, *socket));

    const u64 numOts = num * bitsLen;
    const u64 mask = ringMask(bitsLen);
    BitVector choiceBit(numOts);
    if (bitsLen % 8 == 0) {
        // Preserve byte-wise packing for the existing 64-bit callers.
        const u64 bytesPerValue = bitsLen / 8;
        for (u64 i = 0; i < num; ++i) {
            for (u64 j = 0; j < bytesPerValue; ++j) {
                choiceBit.data()[i * bytesPerValue + j] = static_cast<u8>(in[i] >> (8 * j));
            }
        }
    } else {
        // Adjacent values can share a byte: pack exactly bitsLen choices each.
        for (u64 i = 0; i < num; ++i) {
            for (int shift = 0; shift < bitsLen; ++shift) {
                choiceBit[i * bitsLen + shift] = (in[i] >> shift) & 1;
            }
        }
    }

    std::vector<block> messages(numOts);
    coproto::sync_wait(recv->receive(choiceBit, messages, *prng, *socket));

    // Legacy coproto logging reads eight bytes even from the final short chunk.
    std::vector<u8> compressedBits(roundUpTo(correctionBytesPerValue(bitsLen) * num, 8));
    recvBytes(*socket, compressedBits);

    u64 offset = 0;
    for (u64 i = 0; i < num; ++i) {
        for (int shift = 0; shift < bitsLen; ++shift) {
            const u64 idx = i * bitsLen + shift;
            u64 correction = 0;
            const int byteCount = (bitsLen - shift + 7) / 8;
            for (int j = 0; j < byteCount; ++j) {
                correction |= u64(compressedBits[offset++]) << (8 * j);
            }
            const u64 pad = low(messages[idx]) ^ (choiceBit[idx] ? correction : 0);
            out[i] += pad << shift;
        }
        out[i] &= mask;
    }
}

void runMul(
    std::vector<uint64_t> &sendIn,
    std::vector<uint64_t> &recvIn,
    std::vector<uint64_t> &sendOut,
    std::vector<uint64_t> &recvOut,
    std::array<coproto::AsioSocket, 2> &sockets,
    bool roleInverse,
    int bitsLen)
{
    validateParameters(sendIn.size(), bitsLen);
    validateSizes(sendIn.size(), sendIn, sendOut);
    validateSizes(sendIn.size(), recvIn, recvOut);
    if (sendIn.empty()) {
        return;
    }
    const size_t sendSocket = roleInverse ? 1 : 0;
    const size_t recvSocket = roleInverse ? 0 : 1;
    std::thread send([&] {
        MulSender mul(sendIn.size(), &sockets[sendSocket], bitsLen);
        mul.mul(sendIn, sendOut);
    });
    std::thread recv([&] {
        MulRecver mul(recvIn.size(), &sockets[recvSocket], bitsLen);
        mul.mul(recvIn, recvOut);
    });
    send.join();
    recv.join();
}
