#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/BitVector.h>
#include <vector>

namespace fpsi {

// Privately shuffle XOR-shared bits. Party 1 learns a fresh random permutation;
// party 0 learns neither the permutation nor the reconstructed input/output.
// output[0][i] XOR output[1][i] = input[0][pi[i]] XOR input[1][pi[i]].
// permutation is cleared on party 0. Inputs of size 0 or 1 are local copies.
void permuteShares(oc::u32 party, const oc::BitVector &input, oc::BitVector &output,
    std::vector<oc::u32> &permutation, coproto::Socket &socket);

} // namespace fpsi
