#pragma once

#include <algorithm>
#include <bit>
#include <bitset>
#include <blake3.h>
#include <cmath>
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Common/block.h>
#include <cryptoTools/Crypto/AES.h>
#include <cstddef>
#include <emmintrin.h>
#include <libOTe/TwoChooseOne/ConfigureCode.h>
#include <span>
#include <stdexcept>
#include <tuple>
#include <vector>

using namespace osuCrypto;

class PointSet {
public:
    PointSet() = default;

    PointSet(u64 rows, u64 dimension)
        : mData(rows * dimension)
        , mDimension(dimension)
    {
    }

    u64 size() const
    {
        return mDimension == 0 ? 0 : mData.size() / mDimension;
    }

    u64 dim() const
    {
        return mDimension;
    }

    bool empty() const
    {
        return mData.empty();
    }

    void reserve(u64 rows)
    {
        if (mDimension != 0) {
            mData.reserve(rows * mDimension);
        }
    }

    void push_back(const std::vector<u64> &point)
    {
        if (mDimension == 0) {
            mDimension = point.size();
        }
        if (point.size() != mDimension) {
            throw std::invalid_argument("PointSet dimension mismatch");
        }
        mData.insert(mData.end(), point.begin(), point.end());
    }

    std::span<u64> operator[](u64 row)
    {
        return { mData.data() + row * mDimension, static_cast<std::size_t>(mDimension) };
    }

    std::span<const u64> operator[](u64 row) const
    {
        return { mData.data() + row * mDimension, static_cast<std::size_t>(mDimension) };
    }

    std::vector<u64> &data()
    {
        return mData;
    }

    const std::vector<u64> &data() const
    {
        return mData;
    }

private:
    std::vector<u64> mData;
    u64 mDimension = 0;
};

// Local hash-table keys still compare every coordinate: hash collisions never
// identify two distinct cells. Spans must refer to stable point storage.
struct PointHash {
    std::size_t operator()(std::span<const u64> point) const noexcept
    {
        u64 hash = point.size();
        for (u64 x : point) {
            x += 0x9e3779b97f4a7c15ULL;
            x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
            x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
            hash ^= (x ^ (x >> 31)) + 0x9e3779b97f4a7c15ULL + (hash << 6) + (hash >> 2);
        }
        return hash;
    }
};

struct PointEqual {
    bool operator()(std::span<const u64> a, std::span<const u64> b) const noexcept
    {
        return std::equal(a.begin(), a.end(), b.begin(), b.end());
    }
};

std::tuple<PointSet, PointSet> genInputs(u64 n, u64 d);

inline u64 low(const oc::block &blk)
{
    u64 low64 = _mm_extract_epi64(blk, 0);

    return low64;
}

inline u64 high(const oc::block &blk)
{
    u64 high64 = _mm_extract_epi64(blk, 1);

    return high64;
}

inline bool lsb(const oc::block &blk)
{
    u8 lsb = _mm_extract_epi8(blk, 0) & 1;

    return lsb;
}

inline int bitlen(int x)
{ // x & (-x)
    if (x < 1)
        return 0;
    for (int i = 0; i < 32; i++) {
        int curr = 1 << i;
        if (curr >= x)
            return i;
    }
    return 0;
}

inline uint8_t bool_to_uint8(const uint8_t *data, size_t len)
{
    if (len != 0)
        len = (len > 8 ? 8 : len);
    else
        len = 8;
    uint8_t res = 0;
    for (size_t i = 0; i < len; ++i) {
        if (data[i])
            res |= (1ULL << i);
    }
    return res;
}

inline void uint8_to_bool(uint8_t *data, uint8_t input, int length)
{
    for (int i = 0; i < length; ++i) {
        data[i] = (input & 1) == 1;
        input >>= 1;
    }
}

// Decompose the interval [start, end] using an improved method in appendix
inline std::vector<block> getIntervalPrefix(u64 start, u64 end, int shift = 0)
{
    if (start > end) {
        throw std::runtime_error("decompose improve: end should >= start");
    }

    if (start == end) {
        return { block(0, start) };
    }

    const u64 interval_len = end - start + 1; // interval length
    if (interval_len == 0) {
        throw std::runtime_error("decompose improve: interval length exceeds uint64");
    }
    const u64 bit_width = std::bit_width(interval_len);

    // Find the first multiple of 2^(bit_width-1) at or after start.
    // Unsigned subtraction computes the distance modulo the alignment.
    const u64 mask = (u64 { 1 } << (bit_width - 1)) - 1;
    const u64 gap = (u64 { 0 } - start) & mask;
    if (gap > end - start) {
        throw std::runtime_error("decompose improve: can't find aligned_start");
    }
    const u64 aligned_start = start + gap;

    // step 2
    // right_len = end - aligned_start + 1; left_len = aligned_start - start
    u64 right_len = end - aligned_start + 1; // right side length
    u64 left_len = aligned_start - start;    // left side length

    // convert to binary representation, bitset access is from low bit to high bit
    std::bitset<64> right_bits(right_len); // right_len + left_len = 2\delta + 1
    std::bitset<64> left_bits(left_len);

    std::vector<block> results;       // result set
    results.reserve(2 * bit_width);
    u64 right_pos = aligned_start;    // move right
    u64 left_pos = aligned_start - 1; // move left

    std::vector<block> temp_results;
    temp_results.reserve(2 * bit_width);

    // traverse from high bit to low bit
    for (u64 i = bit_width; i >= 1; i--) {
        if (right_bits[i - 1]) {
            // if right_len's i-th bit is 1
            if (i - 1 > (bit_width - 1 - shift)) {
                temp_results.push_back(block(i - 1, right_pos >> (i - 1)));
            } else {
                results.push_back(block(i - 1, right_pos >> (i - 1)));
            }
            right_pos += (u64 { 1 } << (i - 1));
        }
        if (left_bits[i - 1]) {
            // if left_len's i-th bit is 1
            if (i - 1 > (bit_width - 1 - shift)) {
                temp_results.push_back(block(i - 1, left_pos >> (i - 1)));
            } else {
                results.push_back(block(i - 1, left_pos >> (i - 1)));
            }
            left_pos -= (u64 { 1 } << (i - 1));
        }
    }

    if (shift != 0) {
        for (std::size_t i = 0; i < temp_results.size(); ++i) {
            int len = high(temp_results[i]);
            u64 base = low(temp_results[i]);
            for (u64 j = 0; j < (u64 { 1 } << (len - (bit_width - 1 - shift))); ++j) {
                results.push_back(block(bit_width - 1 - shift, (base << (len - (bit_width - 1 - shift))) + j));
            }
        }
    }

    return results;
}

inline u64 firstLessThan(u64 x, const std::vector<u64> &U)
{
    auto it = std::lower_bound(U.begin(), U.end(), x); // find the first element not less than x

    if (it == U.begin()) {
        // No element is less than x, return 0 or other appropriate value
        return 0;
    }

    --it; // Move to the largest element less than x
    return *it;
}

inline std::vector<block> getIntervalPrefixSet(u64 start, u64 end, const std::vector<u64> &U)
{
    std::vector<block> finalPrefixes;
    auto prefixes = getIntervalPrefix(start, end);
    finalPrefixes.reserve(prefixes.size());
    for (auto &p : prefixes) {
        u64 len = high(p);
        u64 base = low(p);
        if (std::binary_search(U.begin(), U.end(), len)) {
            finalPrefixes.push_back(p);
        } else {
            u64 newLen = firstLessThan(len, U);

            for (u64 j = 0; j < (u64 { 1 } << (len - newLen)); ++j) {
                finalPrefixes.push_back(block(newLen, (base << (len - newLen)) + j));
            }
        }
    }

    return finalPrefixes;
}

inline std::vector<block> getPrefix(u64 x, int maxLen)
{
    std::vector<block> res;
    res.reserve(maxLen);

    for (int len = 0; len < maxLen; len++) {
        res.push_back(block(len, x >> (len)));
    }

    return res;
}

inline std::vector<block> getPrefixSet(u64 x, const std::vector<u64> &U)
{
    std::vector<block> res;
    res.reserve(U.size());

    for (auto &len : U) {
        res.push_back(block(len, x >> (len)));
    }

    return res;
}

inline u64 upBound(block prefix)
{
    u64 len = high(prefix);
    u64 base = low(prefix);
    u64 upper = (u64 { 1 } << len) - 1 + (base << len);

    return upper;
}

inline u64 lowBound(block prefix)
{
    u64 len = high(prefix);
    u64 base = low(prefix);
    u64 lower = base << len;

    return lower;
}

void inline Hash(std::vector<block> &input)
{
    auto n8 = input.size() / 8 * 8;

    // notOneBlock
    // block mask = OneBlock ^ AllOneBlock;

    auto r = input.data();

    for (u64 i = 0; i < n8; i += 8) {
        // r[0] = r[0] & mask;
        // r[1] = r[1] & mask;
        // r[2] = r[2] & mask;
        // r[3] = r[3] & mask;
        // r[4] = r[4] & mask;
        // r[5] = r[5] & mask;
        // r[6] = r[6] & mask;
        // r[7] = r[7] & mask;

        oc::mAesFixedKey.hashBlocks<8>(r, r);
        r += 8;
    }
    for (u64 i = n8; i < input.size(); i++) {
        // input[i] = input[i] & mask;
        input[i] = oc::mAesFixedKey.hashBlock(input[i]);
    }
}

inline uint64_t combination(uint64_t n, uint64_t k)
{
    if (k > n)
        return 0;
    if (k == 0 || k == n)
        return 1;

    // C(n, k) = C(n, n-k)
    if (k > n - k)
        k = n - k;

    uint64_t result = 1;
    for (uint64_t i = 1; i <= k; ++i) {
        result = result * (n - i + 1) / i;
    }

    return result;
}

inline u64 integerPow(u64 base, u64 exponent)
{
    u64 result = 1;
    while (exponent != 0) {
        if (exponent & 1) {
            result *= base;
        }
        exponent >>= 1;
        if (exponent != 0) {
            base *= base;
        }
    }
    return result;
}

inline std::vector<u64> cell(std::span<const u64> data, u64 sidelen)
{
    std::vector<u64> res(data.size(), 0);
    for (size_t i = 0; i < data.size(); ++i) {
        res[i] = data[i] / sidelen;
    }
    return res;
}

inline block blake3_hash(std::span<const u64> cell, u64 dim, block val)
{
    blake3_hasher hasher;
    block hash_out;
    blake3_hasher_init(&hasher);

    auto merge_val = block(high(val) + (dim << 32), low(val));
    blake3_hasher_update(&hasher, merge_val.data(), sizeof(block));
    blake3_hasher_update(&hasher, cell.data(), cell.size() * sizeof(u64));

    blake3_hasher_finalize(&hasher, hash_out.data(), 16);

    return hash_out;
}

inline block blake3_hash(std::span<const u64> cell, u64 dim, u64 val)
{
    blake3_hasher hasher;
    block hash_out;
    blake3_hasher_init(&hasher);

    auto merge_val = block(dim, val);
    blake3_hasher_update(&hasher, merge_val.data(), sizeof(block));
    blake3_hasher_update(&hasher, cell.data(), cell.size() * sizeof(u64));

    blake3_hasher_finalize(&hasher, hash_out.data(), 16);

    return hash_out;
}

inline PointSet neigh(std::span<const u64> point, u64 delta)
{
    int d = point.size();
    u64 cell_num = u64 { 1 } << d;
    std::vector<u64> k0(d);
    std::vector<u64> k1(d);
    PointSet neighbors(cell_num, d);

    for (int i = 0; i < d; ++i) {
        k0[i] = (point[i] - delta) / (2 * delta);
        k1[i] = (point[i] + delta) / (2 * delta);
        if (k0[i] == k1[i]) {
            throw std::runtime_error("neigh error");
        }
    }

    for (size_t i = 0; i < cell_num; i++) {
        for (int j = 0; j < d; j++) {
            if ((i >> j) & 1) {
                neighbors[i][j] = k1[j];
            } else {
                neighbors[i][j] = k0[j];
            }
        }
    }
    return neighbors;
}

// Arithmetic, selection and result OTs retain the original FPSI code.
const osuCrypto::MultType type = osuCrypto::MultType::Tungsten;
