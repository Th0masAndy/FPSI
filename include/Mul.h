#pragma once
#include <array>
#include <coproto/Socket/AsioSocket.h>
#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/block.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtSender.h>
#include <vector>

extern bool LOG;

// Additive multiplication shares in Z/(2^bitsLen), for any width from 1 to 64.
// Inputs use their low bitsLen bits; mul() accumulates into out modulo 2^bitsLen.
class MulSender {
public:
    MulSender(uint64_t num_, coproto::Socket *socket_, int bitsLen_ = 64);
    ~MulSender();
    void mul(std::vector<uint64_t> &in, std::vector<uint64_t> &out);

    uint64_t num;
    const int bitsLen;

private:
    coproto::Socket *socket;
    osuCrypto::SilentOtExtSender *send;
    osuCrypto::PRNG *prng;
};

class MulRecver {
public:
    MulRecver(uint64_t num_, coproto::Socket *socket_, int bitsLen_ = 64);
    ~MulRecver();
    void mul(std::vector<uint64_t> &in, std::vector<uint64_t> &out);

    uint64_t num;
    const int bitsLen;

private:
    coproto::Socket *socket;
    osuCrypto::SilentOtExtReceiver *recv;
    osuCrypto::PRNG *prng;
};

void runMul(
    std::vector<uint64_t> &sendIn,
    std::vector<uint64_t> &recvIn,
    std::vector<uint64_t> &sendOut,
    std::vector<uint64_t> &recvOut,
    std::array<coproto::AsioSocket, 2> &sockets,
    bool roleInverse = false,
    int bitsLen = 64);
