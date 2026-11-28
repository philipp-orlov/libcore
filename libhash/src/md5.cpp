// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "hash/md5.hpp"

#include <cstring>

namespace hash {

namespace {

inline std::uint32_t rotl(std::uint32_t x, int s) noexcept { return (x << s) | (x >> (32 - s)); }

inline std::uint32_t le32(const std::uint8_t* p) noexcept
{
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}

// Each step is a = b + rotl(a + f(b, c, d) + m + k, s), and b is the value the step before made. The forms below keep
// b on the shortest path: all that does not need b is added first, the term with b last. GCC's reassociation pass
// puts the sums in another order and loses 14% (706 MB/s against 820 MB/s on a Cortex-X925), so it is off here.
#define F1(a,b,c,d,m,k,s) { std::uint32_t t = a + m + k, x = c ^ d; t += (x & b) ^ d; a = rotl(t, s) + b; }
#define G1(a,b,c,d,m,k,s) { std::uint32_t t = a + m + k + (c & ~d); t += (b & d); a = rotl(t, s) + b; }
#define H1(a,b,c,d,m,k,s) { std::uint32_t t = a + m + k, x = c ^ d; t += x ^ b; a = rotl(t, s) + b; }
#define I1(a,b,c,d,m,k,s) { std::uint32_t t = a + m + k; t += (b | ~d) ^ c; a = rotl(t, s) + b; }

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("no-tree-reassoc")))
#endif
void blocks(std::uint32_t state[4], const std::uint8_t* p, std::size_t count) noexcept
{
    std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    for (; count; --count, p += 64) {
        std::uint32_t m[16];
        for (int i = 0; i < 16; ++i)
            m[i] = le32(p + 4 * i);
        const std::uint32_t a0 = a, b0 = b, c0 = c, d0 = d;
        F1(a,b,c,d,m[0],0xd76aa478,7) F1(d,a,b,c,m[1],0xe8c7b756,12) F1(c,d,a,b,m[2],0x242070db,17) F1(b,c,d,a,m[3],0xc1bdceee,22)
        F1(a,b,c,d,m[4],0xf57c0faf,7) F1(d,a,b,c,m[5],0x4787c62a,12) F1(c,d,a,b,m[6],0xa8304613,17) F1(b,c,d,a,m[7],0xfd469501,22)
        F1(a,b,c,d,m[8],0x698098d8,7) F1(d,a,b,c,m[9],0x8b44f7af,12) F1(c,d,a,b,m[10],0xffff5bb1,17) F1(b,c,d,a,m[11],0x895cd7be,22)
        F1(a,b,c,d,m[12],0x6b901122,7) F1(d,a,b,c,m[13],0xfd987193,12) F1(c,d,a,b,m[14],0xa679438e,17) F1(b,c,d,a,m[15],0x49b40821,22)
        G1(a,b,c,d,m[1],0xf61e2562,5) G1(d,a,b,c,m[6],0xc040b340,9) G1(c,d,a,b,m[11],0x265e5a51,14) G1(b,c,d,a,m[0],0xe9b6c7aa,20)
        G1(a,b,c,d,m[5],0xd62f105d,5) G1(d,a,b,c,m[10],0x02441453,9) G1(c,d,a,b,m[15],0xd8a1e681,14) G1(b,c,d,a,m[4],0xe7d3fbc8,20)
        G1(a,b,c,d,m[9],0x21e1cde6,5) G1(d,a,b,c,m[14],0xc33707d6,9) G1(c,d,a,b,m[3],0xf4d50d87,14) G1(b,c,d,a,m[8],0x455a14ed,20)
        G1(a,b,c,d,m[13],0xa9e3e905,5) G1(d,a,b,c,m[2],0xfcefa3f8,9) G1(c,d,a,b,m[7],0x676f02d9,14) G1(b,c,d,a,m[12],0x8d2a4c8a,20)
        H1(a,b,c,d,m[5],0xfffa3942,4) H1(d,a,b,c,m[8],0x8771f681,11) H1(c,d,a,b,m[11],0x6d9d6122,16) H1(b,c,d,a,m[14],0xfde5380c,23)
        H1(a,b,c,d,m[1],0xa4beea44,4) H1(d,a,b,c,m[4],0x4bdecfa9,11) H1(c,d,a,b,m[7],0xf6bb4b60,16) H1(b,c,d,a,m[10],0xbebfbc70,23)
        H1(a,b,c,d,m[13],0x289b7ec6,4) H1(d,a,b,c,m[0],0xeaa127fa,11) H1(c,d,a,b,m[3],0xd4ef3085,16) H1(b,c,d,a,m[6],0x04881d05,23)
        H1(a,b,c,d,m[9],0xd9d4d039,4) H1(d,a,b,c,m[12],0xe6db99e5,11) H1(c,d,a,b,m[15],0x1fa27cf8,16) H1(b,c,d,a,m[2],0xc4ac5665,23)
        I1(a,b,c,d,m[0],0xf4292244,6) I1(d,a,b,c,m[7],0x432aff97,10) I1(c,d,a,b,m[14],0xab9423a7,15) I1(b,c,d,a,m[5],0xfc93a039,21)
        I1(a,b,c,d,m[12],0x655b59c3,6) I1(d,a,b,c,m[3],0x8f0ccc92,10) I1(c,d,a,b,m[10],0xffeff47d,15) I1(b,c,d,a,m[1],0x85845dd1,21)
        I1(a,b,c,d,m[8],0x6fa87e4f,6) I1(d,a,b,c,m[15],0xfe2ce6e0,10) I1(c,d,a,b,m[6],0xa3014314,15) I1(b,c,d,a,m[13],0x4e0811a1,21)
        I1(a,b,c,d,m[4],0xf7537e82,6) I1(d,a,b,c,m[11],0xbd3af235,10) I1(c,d,a,b,m[2],0x2ad7d2bb,15) I1(b,c,d,a,m[9],0xeb86d391,21)
        a += a0;
        b += b0;
        c += c0;
        d += d0;
    }
    state[0] = a;
    state[1] = b;
    state[2] = c;
    state[3] = d;
}

#undef F1
#undef G1
#undef H1
#undef I1

}  // namespace

void Md5::update(const void* data, std::size_t size) noexcept
{
    const auto* p = static_cast<const std::uint8_t*>(data);
    const std::size_t held = std::size_t(bytes_ & 63);
    bytes_ += size;
    if (held) {
        const std::size_t room = 64 - held;
        if (size < room) {
            std::memcpy(pending_ + held, p, size);
            return;
        }
        std::memcpy(pending_ + held, p, room);
        blocks(state_, pending_, 1);
        p += room;
        size -= room;
    }
    blocks(state_, p, size / 64);
    if (size & 63)
        std::memcpy(pending_, p + (size & ~std::size_t(63)), size & 63);
}

void Md5::finish(std::uint8_t out[kDigestBytes]) noexcept
{
    const std::uint64_t bits = bytes_ * 8;
    std::size_t held = std::size_t(bytes_ & 63);
    pending_[held++] = 0x80;
    if (held > 56) {
        std::memset(pending_ + held, 0, 64 - held);
        blocks(state_, pending_, 1);
        held = 0;
    }
    std::memset(pending_ + held, 0, 56 - held);
    for (int i = 0; i < 8; ++i)
        pending_[56 + i] = std::uint8_t(bits >> (8 * i));
    blocks(state_, pending_, 1);
    for (int i = 0; i < 16; ++i)
        out[i] = std::uint8_t(state_[i / 4] >> (8 * (i % 4)));
}

}  // namespace hash
