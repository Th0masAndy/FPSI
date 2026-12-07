#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/Defines.h>
#include <vector>

// Each party supplies XOR shares of lhs and rhs; output shares encode lhs AND rhs.
// Each input byte must be 0 or 1. Output is resized to num; empty input is local.
class AndSender {
public:
    AndSender(oc::u64 num, coproto::Socket *socket);
    void andBits(const std::vector<oc::u8> &lhs, const std::vector<oc::u8> &rhs, std::vector<oc::u8> &out);

private:
    oc::u64 mNum;
    coproto::Socket *mSocket;
};

class AndRecver {
public:
    AndRecver(oc::u64 num, coproto::Socket *socket);
    void andBits(const std::vector<oc::u8> &lhs, const std::vector<oc::u8> &rhs, std::vector<oc::u8> &out);

private:
    oc::u64 mNum;
    coproto::Socket *mSocket;
};
