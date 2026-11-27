// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// BLAKE2b, RFC 7693.
#include <cstring>
#include <stdexcept>

#include "pass/pass.hpp"
#include "pass_internal.hpp"

namespace pass {
namespace detail {

namespace {

const std::uint64_t kIv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};
const std::uint8_t kSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

inline std::uint64_t rotr(std::uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

}  // namespace

void Blake2b::init(std::size_t outLength, std::string_view key)
{
    if (outLength == 0 || outLength > 64 || key.size() > 64)
        throw std::invalid_argument("blake2b: output 1 to 64 bytes, key up to 64");
    for (int i = 0; i < 8; ++i)
        h[i] = kIv[i];
    h[0] ^= 0x01010000ULL ^ (std::uint64_t(key.size()) << 8) ^ outLength;
    t[0] = t[1] = 0;
    filled = 0;
    out = outLength;
    if (!key.empty()) {
        std::uint8_t block[128] = {};
        std::memcpy(block, key.data(), key.size());
        update(block, 128);
    }
}

void Blake2b::compress(const std::uint8_t* block, bool last)
{
    std::uint64_t m[16], v[16];
    for (int i = 0; i < 16; ++i)
        m[i] = load64(block + 8 * i);
    for (int i = 0; i < 8; ++i) {
        v[i] = h[i];
        v[i + 8] = kIv[i];
    }
    v[12] ^= t[0];
    v[13] ^= t[1];
    if (last)
        v[14] = ~v[14];
    auto g = [&](int a, int b, int c, int d, std::uint64_t x, std::uint64_t y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = rotr(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr(v[b] ^ v[c], 63);
    };
    for (int r = 0; r < 12; ++r) {
        const std::uint8_t* s = kSigma[r];
        g(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; ++i)
        h[i] ^= v[i] ^ v[i + 8];
}

void Blake2b::update(const void* data, std::size_t size)
{
    const auto* p = static_cast<const std::uint8_t*>(data);
    while (size > 0) {
        // A full buffer is compressed only once more input comes: the last block is compressed as the last.
        if (filled == 128) {
            t[0] += 128;
            if (t[0] < 128)
                ++t[1];
            compress(buffer, false);
            filled = 0;
        }
        const std::size_t n = std::min<std::size_t>(128 - filled, size);
        std::memcpy(buffer + filled, p, n);
        filled += n;
        p += n;
        size -= n;
    }
}

void Blake2b::final(std::uint8_t* output)
{
    t[0] += filled;
    if (t[0] < filled)
        ++t[1];
    std::memset(buffer + filled, 0, 128 - filled);
    compress(buffer, true);
    std::uint8_t full[64];
    for (int i = 0; i < 8; ++i)
        store64(full + 8 * i, h[i]);
    std::memcpy(output, full, out);
}

}  // namespace detail

std::string blake2b(std::string_view data, std::size_t outLength, std::string_view key)
{
    detail::Blake2b b;
    b.init(outLength, key);
    b.update(data.data(), data.size());
    std::string out(outLength, '\0');
    b.final(reinterpret_cast<std::uint8_t*>(&out[0]));
    return out;
}

bool constantTimeEqual(std::string_view a, std::string_view b) noexcept
{
    if (a.size() != b.size())
        return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0;
}

}  // namespace pass
