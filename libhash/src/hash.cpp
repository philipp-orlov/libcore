// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "hash/hash.hpp"

#include <cstring>
#include <utility>

#include "base/xxh3.hpp"

namespace hash {

namespace {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

inline u32 r32(const u8* p)
{
    u32 v;
    std::memcpy(&v, p, 4);
    return v;  // little-endian hosts only (as libbase)
}
inline u64 r64(const u8* p)
{
    u64 v;
    std::memcpy(&v, p, 8);
    return v;
}
inline u32 rotl32(u32 x, int r) { return (x << r) | (x >> (32 - r)); }
inline u32 rotr32(u32 x, int r) { return r == 0 ? x : (x >> r) | (x << (32 - r)); }
inline u64 rotl64(u64 x, int r) { return (x << r) | (x >> (64 - r)); }
inline u64 rotr64(u64 x, int r) { return r == 0 ? x : (x >> r) | (x << (64 - r)); }
inline u32 bswap32(u32 x) { return __builtin_bswap32(x); }
inline u64 bswap64(u64 x) { return __builtin_bswap64(x); }
__extension__ typedef unsigned __int128 u128;
inline void mum(u64& a, u64& b)
{
    const u128 r = static_cast<u128>(a) * b;
    a = u64(r);
    b = u64(r >> 64);
}
inline u64 mix(u64 a, u64 b)
{
    mum(a, b);
    return a ^ b;
}

}  // namespace

// ---- wyhash final 4 ----
std::uint64_t wyhash(const void* data, std::size_t len, std::uint64_t seed) noexcept
{
    static const u64 s[4] = {0xa0761d6478bd642fULL, 0xe7037ed1a0b428dbULL, 0x8ebc6af09c88c6e3ULL, 0x589965cc75374cc3ULL};
    const u8* p = static_cast<const u8*>(data);
    seed ^= mix(seed ^ s[0], s[1]);
    u64 a, b;
    if (len <= 16) {
        if (len >= 4) {
            a = (u64(r32(p)) << 32) | r32(p + ((len >> 3) << 2));
            b = (u64(r32(p + len - 4)) << 32) | r32(p + len - 4 - ((len >> 3) << 2));
        } else if (len > 0) {
            a = (u64(p[0]) << 16) | (u64(p[len >> 1]) << 8) | p[len - 1];
            b = 0;
        } else {
            a = b = 0;
        }
    } else {
        std::size_t i = len;
        if (i > 48) {
            u64 see1 = seed, see2 = seed;
            do {
                seed = mix(r64(p) ^ s[1], r64(p + 8) ^ seed);
                see1 = mix(r64(p + 16) ^ s[2], r64(p + 24) ^ see1);
                see2 = mix(r64(p + 32) ^ s[3], r64(p + 40) ^ see2);
                p += 48;
                i -= 48;
            } while (i > 48);
            seed ^= see1 ^ see2;
        }
        while (i > 16) {
            seed = mix(r64(p) ^ s[1], r64(p + 8) ^ seed);
            i -= 16;
            p += 16;
        }
        a = r64(p + i - 16);
        b = r64(p + i - 8);
    }
    a ^= s[1];
    b ^= seed;
    mum(a, b);
    return mix(a ^ s[0] ^ len, b ^ s[1]);
}

// ---- xxHash32 and xxHash64 ----
namespace {
constexpr u32 P32_1 = 0x9E3779B1U, P32_2 = 0x85EBCA77U, P32_3 = 0xC2B2AE3DU, P32_4 = 0x27D4EB2FU, P32_5 = 0x165667B1U;
constexpr u64 P64_1 = 0x9E3779B185EBCA87ULL, P64_2 = 0xC2B2AE3D27D4EB4FULL, P64_3 = 0x165667B19E3779F9ULL,
              P64_4 = 0x85EBCA77C2B2AE63ULL, P64_5 = 0x27D4EB2F165667C5ULL;
inline u32 round32(u32 acc, u32 in) { return rotl32(acc + in * P32_2, 13) * P32_1; }
inline u64 round64(u64 acc, u64 in) { return rotl64(acc + in * P64_2, 31) * P64_1; }
inline u64 merge64(u64 acc, u64 v) { return (acc ^ round64(0, v)) * P64_1 + P64_4; }
}  // namespace

std::uint32_t xxhash32(const void* data, std::size_t len, std::uint32_t seed) noexcept
{
    const u8* p = static_cast<const u8*>(data);
    const u8* end = p + len;
    u32 h;
    if (len >= 16) {
        u32 v1 = seed + P32_1 + P32_2, v2 = seed + P32_2, v3 = seed, v4 = seed - P32_1;
        do {
            v1 = round32(v1, r32(p));
            v2 = round32(v2, r32(p + 4));
            v3 = round32(v3, r32(p + 8));
            v4 = round32(v4, r32(p + 12));
            p += 16;
        } while (p + 16 <= end);
        h = rotl32(v1, 1) + rotl32(v2, 7) + rotl32(v3, 12) + rotl32(v4, 18);
    } else {
        h = seed + P32_5;
    }
    h += u32(len);
    for (; p + 4 <= end; p += 4)
        h = rotl32(h + r32(p) * P32_3, 17) * P32_4;
    for (; p < end; ++p)
        h = rotl32(h + *p * P32_5, 11) * P32_1;
    h ^= h >> 15;
    h *= P32_2;
    h ^= h >> 13;
    h *= P32_3;
    return h ^ (h >> 16);
}

std::uint64_t xxhash64(const void* data, std::size_t len, std::uint64_t seed) noexcept
{
    const u8* p = static_cast<const u8*>(data);
    const u8* end = p + len;
    u64 h;
    if (len >= 32) {
        u64 v1 = seed + P64_1 + P64_2, v2 = seed + P64_2, v3 = seed, v4 = seed - P64_1;
        do {
            v1 = round64(v1, r64(p));
            v2 = round64(v2, r64(p + 8));
            v3 = round64(v3, r64(p + 16));
            v4 = round64(v4, r64(p + 24));
            p += 32;
        } while (p + 32 <= end);
        h = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
        h = merge64(h, v1);
        h = merge64(h, v2);
        h = merge64(h, v3);
        h = merge64(h, v4);
    } else {
        h = seed + P64_5;
    }
    h += u64(len);
    for (; p + 8 <= end; p += 8)
        h = rotl64(h ^ round64(0, r64(p)), 27) * P64_1 + P64_4;
    if (p + 4 <= end) {
        h = rotl64(h ^ (u64(r32(p)) * P64_1), 23) * P64_2 + P64_3;
        p += 4;
    }
    for (; p < end; ++p)
        h = rotl64(h ^ (*p * P64_5), 11) * P64_1;
    h ^= h >> 33;
    h *= P64_2;
    h ^= h >> 29;
    h *= P64_3;
    return h ^ (h >> 32);
}

// ---- XXH3-64 with a seed (scalar; seed 0 goes to libbase's, which has the vector kernels) ----
namespace {
alignas(8) const u8 kXxh3Secret[192] = {
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c, 0xde, 0xd4, 0x6d, 0xe9,
    0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f, 0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78,
    0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21, 0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6,
    0x81, 0x3a, 0x26, 0x4c, 0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8, 0xa8, 0xfa, 0x76, 0x3f,
    0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d, 0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31,
    0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64, 0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff,
    0xfa, 0x13, 0x63, 0xeb, 0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce, 0x45, 0xcb, 0x3a, 0x8f,
    0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
};
constexpr u64 PMX1 = 0x165667919E3779F9ULL, PMX2 = 0x9FB21C651E98DF25ULL;
inline u64 fold(u64 a, u64 b)
{
    mum(a, b);
    return a ^ b;
}
inline u64 xxh64Avalanche(u64 h)
{
    h ^= h >> 33;
    h *= P64_2;
    h ^= h >> 29;
    h *= P64_3;
    return h ^ (h >> 32);
}
inline u64 avalanche3(u64 h)
{
    h ^= h >> 37;
    h *= PMX1;
    return h ^ (h >> 32);
}
inline u64 rrmxmx(u64 h, u64 len)
{
    h ^= rotl64(h, 49) ^ rotl64(h, 24);
    h *= PMX2;
    h ^= (h >> 35) + len;
    h *= PMX2;
    return h ^ (h >> 28);
}
inline u64 mix16(const u8* in, const u8* sec, u64 seed)
{
    return fold(r64(in) ^ (r64(sec) + seed), r64(in + 8) ^ (r64(sec + 8) - seed));
}
u64 xxh3Long(const u8* in, std::size_t len, const u8* secret)
{
    u64 acc[8] = {P32_3, P64_1, P64_2, P64_3, P64_4, P32_2, P64_5, P32_1};
    auto accumulate = [&](const u8* stripe, const u8* sec) {
        for (int i = 0; i < 8; ++i) {
            const u64 v = r64(stripe + 8 * i);
            const u64 k = v ^ r64(sec + 8 * i);
            acc[i ^ 1] += v;
            acc[i] += (k & 0xFFFFFFFFULL) * (k >> 32);
        }
    };
    auto scramble = [&](const u8* sec) {
        for (int i = 0; i < 8; ++i) {
            u64 a = acc[i];
            a ^= a >> 47;
            a ^= r64(sec + 8 * i);
            acc[i] = a * P32_1;
        }
    };
    const std::size_t stripesPerBlock = (192 - 64) / 8;
    const std::size_t blockLen = 64 * stripesPerBlock;
    const std::size_t blocks = (len - 1) / blockLen;
    for (std::size_t b = 0; b < blocks; ++b) {
        for (std::size_t s = 0; s < stripesPerBlock; ++s)
            accumulate(in + b * blockLen + s * 64, secret + s * 8);
        scramble(secret + 192 - 64);
    }
    const std::size_t stripes = ((len - 1) - blockLen * blocks) / 64;
    for (std::size_t s = 0; s < stripes; ++s)
        accumulate(in + blocks * blockLen + s * 64, secret + s * 8);
    accumulate(in + len - 64, secret + 192 - 64 - 7);
    u64 r = u64(len) * P64_1;
    for (int i = 0; i < 4; ++i)
        r += fold(acc[2 * i] ^ r64(secret + 11 + 16 * i), acc[2 * i + 1] ^ r64(secret + 11 + 16 * i + 8));
    return avalanche3(r);
}
}  // namespace

std::uint64_t xxh3_64(const void* data, std::size_t len, std::uint64_t seed) noexcept
{
    if (seed == 0)
        return base::xxh3_64(data, len);
    const u8* in = static_cast<const u8*>(data);
    const u8* s = kXxh3Secret;
    if (len <= 16) {
        if (len > 8) {
            const u64 lo = r64(in) ^ ((r64(s + 24) ^ r64(s + 32)) + seed);
            const u64 hi = r64(in + len - 8) ^ ((r64(s + 40) ^ r64(s + 48)) - seed);
            return avalanche3(u64(len) + bswap64(lo) + hi + fold(lo, hi));
        }
        if (len >= 4) {
            const u64 sd = seed ^ (u64(bswap32(u32(seed))) << 32);
            const u64 combined = u64(r32(in + len - 4)) + (u64(r32(in)) << 32);
            return rrmxmx(combined ^ ((r64(s + 8) ^ r64(s + 16)) - sd), len);
        }
        if (len > 0) {
            const u32 combined = (u32(in[0]) << 16) | (u32(in[len >> 1]) << 24) | in[len - 1] | (u32(len) << 8);
            return xxh64Avalanche(u64(combined) ^ (u64(r32(s) ^ r32(s + 4)) + seed));
        }
        return xxh64Avalanche(seed ^ (r64(s + 56) ^ r64(s + 64)));
    }
    if (len <= 128) {
        u64 acc = u64(len) * P64_1;
        if (len > 32) {
            if (len > 64) {
                if (len > 96) {
                    acc += mix16(in + 48, s + 96, seed);
                    acc += mix16(in + len - 64, s + 112, seed);
                }
                acc += mix16(in + 32, s + 64, seed);
                acc += mix16(in + len - 48, s + 80, seed);
            }
            acc += mix16(in + 16, s + 32, seed);
            acc += mix16(in + len - 32, s + 48, seed);
        }
        acc += mix16(in, s, seed);
        acc += mix16(in + len - 16, s + 16, seed);
        return avalanche3(acc);
    }
    if (len <= 240) {
        u64 acc = u64(len) * P64_1;
        for (std::size_t i = 0; i < 8; ++i)
            acc += mix16(in + 16 * i, s + 16 * i, seed);
        acc = avalanche3(acc);
        for (std::size_t i = 8; i < len / 16; ++i)
            acc += mix16(in + 16 * i, s + 16 * (i - 8) + 3, seed);
        acc += mix16(in + len - 16, s + 136 - 17, seed);
        return avalanche3(acc);
    }
    alignas(8) u8 custom[192];
    for (int i = 0; i < 12; ++i) {
        const u64 lo = r64(s + 16 * i) + seed;
        const u64 hi = r64(s + 16 * i + 8) - seed;
        std::memcpy(custom + 16 * i, &lo, 8);
        std::memcpy(custom + 16 * i + 8, &hi, 8);
    }
    return xxh3Long(in, len, custom);
}

// ---- MurmurHash ----
std::uint32_t murmur3_32(const void* data, std::size_t len, std::uint32_t seed) noexcept
{
    const u8* p = static_cast<const u8*>(data);
    const u32 c1 = 0xcc9e2d51, c2 = 0x1b873593;
    u32 h = seed;
    const std::size_t blocks = len / 4;
    for (std::size_t i = 0; i < blocks; ++i) {
        u32 k = r32(p + 4 * i);
        k *= c1;
        k = rotl32(k, 15);
        k *= c2;
        h ^= k;
        h = rotl32(h, 13);
        h = h * 5 + 0xe6546b64;
    }
    const u8* tail = p + blocks * 4;
    u32 k = 0;
    switch (len & 3) {
        case 3: k ^= u32(tail[2]) << 16; [[fallthrough]];
        case 2: k ^= u32(tail[1]) << 8; [[fallthrough]];
        case 1:
            k ^= tail[0];
            k *= c1;
            k = rotl32(k, 15);
            k *= c2;
            h ^= k;
    }
    h ^= u32(len);
    h ^= h >> 16;
    h *= 0x85ebca6b;
    h ^= h >> 13;
    h *= 0xc2b2ae35;
    return h ^ (h >> 16);
}

std::uint32_t murmur2_32(const void* data, std::size_t len, std::uint32_t seed) noexcept
{
    const u8* p = static_cast<const u8*>(data);
    const u32 m = 0x5bd1e995;
    u32 h = seed ^ u32(len);
    while (len >= 4) {
        u32 k = r32(p);
        k *= m;
        k ^= k >> 24;
        k *= m;
        h *= m;
        h ^= k;
        p += 4;
        len -= 4;
    }
    switch (len) {
        case 3: h ^= u32(p[2]) << 16; [[fallthrough]];
        case 2: h ^= u32(p[1]) << 8; [[fallthrough]];
        case 1:
            h ^= p[0];
            h *= m;
    }
    h ^= h >> 13;
    h *= m;
    return h ^ (h >> 15);
}

std::uint64_t murmur64a(const void* data, std::size_t len, std::uint64_t seed) noexcept
{
    const u8* p = static_cast<const u8*>(data);
    const u64 m = 0xc6a4a7935bd1e995ULL;
    u64 h = seed ^ (u64(len) * m);
    const std::size_t blocks = len / 8;
    for (std::size_t i = 0; i < blocks; ++i) {
        u64 k = r64(p + 8 * i);
        k *= m;
        k ^= k >> 47;
        k *= m;
        h ^= k;
        h *= m;
    }
    const u8* tail = p + blocks * 8;
    switch (len & 7) {
        case 7: h ^= u64(tail[6]) << 48; [[fallthrough]];
        case 6: h ^= u64(tail[5]) << 40; [[fallthrough]];
        case 5: h ^= u64(tail[4]) << 32; [[fallthrough]];
        case 4: h ^= u64(tail[3]) << 24; [[fallthrough]];
        case 3: h ^= u64(tail[2]) << 16; [[fallthrough]];
        case 2: h ^= u64(tail[1]) << 8; [[fallthrough]];
        case 1:
            h ^= tail[0];
            h *= m;
    }
    h ^= h >> 47;
    h *= m;
    return h ^ (h >> 47);
}

// ---- CityHash 1.1 ----
namespace {
constexpr u64 k0 = 0xc3a5c85c97cb3127ULL, k1 = 0xb492b66fbe98f273ULL, k2 = 0x9ae16a3b2f90404fULL;
constexpr u32 cc1 = 0xcc9e2d51, cc2 = 0x1b873593;
inline u32 fmix(u32 h)
{
    h ^= h >> 16;
    h *= 0x85ebca6b;
    h ^= h >> 13;
    h *= 0xc2b2ae35;
    return h ^ (h >> 16);
}
inline u32 mur(u32 a, u32 h)
{
    a *= cc1;
    a = rotr32(a, 17);
    a *= cc2;
    h ^= a;
    h = rotr32(h, 19);
    return h * 5 + 0xe6546b64;
}
u32 hash32Len0to4(const u8* s, std::size_t len)
{
    u32 b = 0, c = 9;
    for (std::size_t i = 0; i < len; ++i) {
        const signed char v = static_cast<signed char>(s[i]);
        b = b * cc1 + u32(v);
        c ^= b;
    }
    return fmix(mur(b, mur(u32(len), c)));
}
u32 hash32Len5to12(const u8* s, std::size_t len)
{
    u32 a = u32(len), b = u32(len) * 5, c = 9, d = b;
    a += r32(s);
    b += r32(s + len - 4);
    c += r32(s + ((len >> 1) & 4));
    return fmix(mur(c, mur(b, mur(a, d))));
}
u32 hash32Len13to24(const u8* s, std::size_t len)
{
    const u32 a = r32(s - 4 + (len >> 1)), b = r32(s + 4), c = r32(s + len - 8), d = r32(s + (len >> 1)), e = r32(s),
              f = r32(s + len - 4), h = u32(len);
    return fmix(mur(f, mur(e, mur(d, mur(c, mur(b, mur(a, h)))))));
}
inline u64 shiftMix(u64 v) { return v ^ (v >> 47); }
inline u64 hashLen16(u64 u, u64 v, u64 mul)
{
    u64 a = (u ^ v) * mul;
    a ^= a >> 47;
    u64 b = (v ^ a) * mul;
    b ^= b >> 47;
    return b * mul;
}
inline u64 hashLen16(u64 u, u64 v) { return hashLen16(u, v, 0x9ddfea08eb382d69ULL); }
u64 hashLen0to16(const u8* s, std::size_t len)
{
    if (len >= 8) {
        const u64 mul = k2 + len * 2, a = r64(s) + k2, b = r64(s + len - 8);
        const u64 c = rotr64(b, 37) * mul + a, d = (rotr64(a, 25) + b) * mul;
        return hashLen16(c, d, mul);
    }
    if (len >= 4) {
        const u64 mul = k2 + len * 2, a = r32(s);
        return hashLen16(len + (a << 3), r32(s + len - 4), mul);
    }
    if (len > 0) {
        const u8 a = s[0], b = s[len >> 1], c = s[len - 1];
        const u32 y = u32(a) + (u32(b) << 8), z = u32(len) + (u32(c) << 2);
        return shiftMix(y * k2 ^ z * k0) * k2;
    }
    return k2;
}
u64 hashLen17to32(const u8* s, std::size_t len)
{
    const u64 mul = k2 + len * 2, a = r64(s) * k1, b = r64(s + 8), c = r64(s + len - 8) * mul, d = r64(s + len - 16) * k2;
    return hashLen16(rotr64(a + b, 43) + rotr64(c, 30) + d, a + rotr64(b + k2, 18) + c, mul);
}
std::pair<u64, u64> weak32(u64 w, u64 x, u64 y, u64 z, u64 a, u64 b)
{
    a += w;
    b = rotr64(b + a + z, 21);
    const u64 c = a;
    a += x;
    a += y;
    b += rotr64(a, 44);
    return {a + z, b + c};
}
inline std::pair<u64, u64> weak32(const u8* s, u64 a, u64 b) { return weak32(r64(s), r64(s + 8), r64(s + 16), r64(s + 24), a, b); }
u64 hashLen33to64(const u8* s, std::size_t len)
{
    const u64 mul = k2 + len * 2;
    u64 a = r64(s) * k2, b = r64(s + 8);
    const u64 c = r64(s + len - 24), d = r64(s + len - 32), e = r64(s + 16) * k2, f = r64(s + 24) * 9, g = r64(s + len - 8),
              h = r64(s + len - 16) * mul;
    const u64 u = rotr64(a + g, 43) + (rotr64(b, 30) + c) * 9, v = ((a + g) ^ d) + f + 1, w = bswap64((u + v) * mul) + h,
              x = rotr64(e + f, 42) + c, y = (bswap64((v + w) * mul) + g) * mul, z = e + f + c;
    a = bswap64((x + z) * mul + y) + b;
    b = shiftMix((z + a) * mul + d + h) * mul;
    return b + x;
}
}  // namespace

std::uint32_t cityHash32(const void* data, std::size_t len) noexcept
{
    const u8* s = static_cast<const u8*>(data);
    if (len <= 24)
        return len <= 12 ? (len <= 4 ? hash32Len0to4(s, len) : hash32Len5to12(s, len)) : hash32Len13to24(s, len);
    u32 h = u32(len), g = cc1 * u32(len), f = g;
    const u32 a0 = rotr32(r32(s + len - 4) * cc1, 17) * cc2, a1 = rotr32(r32(s + len - 8) * cc1, 17) * cc2,
              a2 = rotr32(r32(s + len - 16) * cc1, 17) * cc2, a3 = rotr32(r32(s + len - 12) * cc1, 17) * cc2,
              a4 = rotr32(r32(s + len - 20) * cc1, 17) * cc2;
    h ^= a0;
    h = rotr32(h, 19);
    h = h * 5 + 0xe6546b64;
    h ^= a2;
    h = rotr32(h, 19);
    h = h * 5 + 0xe6546b64;
    g ^= a1;
    g = rotr32(g, 19);
    g = g * 5 + 0xe6546b64;
    g ^= a3;
    g = rotr32(g, 19);
    g = g * 5 + 0xe6546b64;
    f += a4;
    f = rotr32(f, 19);
    f = f * 5 + 0xe6546b64;
    std::size_t iters = (len - 1) / 20;
    do {
        const u32 b0 = rotr32(r32(s) * cc1, 17) * cc2, b1 = r32(s + 4), b2 = rotr32(r32(s + 8) * cc1, 17) * cc2,
                  b3 = rotr32(r32(s + 12) * cc1, 17) * cc2, b4 = r32(s + 16);
        h ^= b0;
        h = rotr32(h, 18);
        h = h * 5 + 0xe6546b64;
        f += b1;
        f = rotr32(f, 19);
        f = f * cc1;
        g += b2;
        g = rotr32(g, 18);
        g = g * 5 + 0xe6546b64;
        h ^= b3 + b1;
        h = rotr32(h, 19);
        h = h * 5 + 0xe6546b64;
        g ^= b4;
        g = bswap32(g) * 5;
        h += b4 * 5;
        h = bswap32(h);
        f += b0;
        std::swap(f, h);
        std::swap(f, g);
        s += 20;
    } while (--iters != 0);
    g = rotr32(g, 11) * cc1;
    g = rotr32(g, 17) * cc1;
    f = rotr32(f, 11) * cc1;
    f = rotr32(f, 17) * cc1;
    h = rotr32(h + g, 19);
    h = h * 5 + 0xe6546b64;
    h = rotr32(h, 17) * cc1;
    h = rotr32(h + f, 19);
    h = h * 5 + 0xe6546b64;
    h = rotr32(h, 17) * cc1;
    return h;
}

std::uint64_t cityHash64(const void* data, std::size_t len) noexcept
{
    const u8* s = static_cast<const u8*>(data);
    if (len <= 32)
        return len <= 16 ? hashLen0to16(s, len) : hashLen17to32(s, len);
    if (len <= 64)
        return hashLen33to64(s, len);
    u64 x = r64(s + len - 40);
    u64 y = r64(s + len - 16) + r64(s + len - 56);
    u64 z = hashLen16(r64(s + len - 48) + len, r64(s + len - 24));
    std::pair<u64, u64> v = weak32(s + len - 64, len, z);
    std::pair<u64, u64> w = weak32(s + len - 32, y + k1, x);
    x = x * k1 + r64(s);
    len = (len - 1) & ~std::size_t(63);
    do {
        x = rotr64(x + y + v.first + r64(s + 8), 37) * k1;
        y = rotr64(y + v.second + r64(s + 48), 42) * k1;
        x ^= w.second;
        y += v.first + r64(s + 40);
        z = rotr64(z + w.first, 33) * k1;
        v = weak32(s, v.second * k1, x + w.first);
        w = weak32(s + 32, z + w.second, y + r64(s + 16));
        std::swap(z, x);
        s += 64;
        len -= 64;
    } while (len != 0);
    return hashLen16(hashLen16(v.first, w.first) + shiftMix(y) * k1 + z, hashLen16(v.second, w.second) + x);
}

std::uint64_t cityHash64WithSeed(const void* data, std::size_t len, std::uint64_t seed) noexcept
{
    return hashLen16(cityHash64(data, len) - k2, seed);
}

// ---- rapidhash ----
std::uint64_t rapidhash(const void* data, std::size_t len, std::uint64_t seed) noexcept
{
    static const u64 sec[3] = {0x2d358dccaa6c78a5ULL, 0x8bb84b93962eacc9ULL, 0x4b33a62ed433d4a3ULL};
    const u8* p = static_cast<const u8*>(data);
    seed ^= mix(seed ^ sec[0], sec[1]) ^ len;
    u64 a, b;
    if (len <= 16) {
        if (len >= 4) {
            const u8* plast = p + len - 4;
            a = (u64(r32(p)) << 32) | r32(plast);
            const u64 delta = (len & 24) >> (len >> 3);
            b = (u64(r32(p + delta)) << 32) | r32(plast - delta);
        } else if (len > 0) {
            a = (u64(p[0]) << 56) | (u64(p[len >> 1]) << 32) | p[len - 1];
            b = 0;
        } else {
            a = b = 0;
        }
    } else {
        std::size_t i = len;
        if (i > 48) {
            u64 see1 = seed, see2 = seed;
            while (i >= 96) {
                seed = mix(r64(p) ^ sec[0], r64(p + 8) ^ seed);
                see1 = mix(r64(p + 16) ^ sec[1], r64(p + 24) ^ see1);
                see2 = mix(r64(p + 32) ^ sec[2], r64(p + 40) ^ see2);
                seed = mix(r64(p + 48) ^ sec[0], r64(p + 56) ^ seed);
                see1 = mix(r64(p + 64) ^ sec[1], r64(p + 72) ^ see1);
                see2 = mix(r64(p + 80) ^ sec[2], r64(p + 88) ^ see2);
                p += 96;
                i -= 96;
            }
            if (i >= 48) {
                seed = mix(r64(p) ^ sec[0], r64(p + 8) ^ seed);
                see1 = mix(r64(p + 16) ^ sec[1], r64(p + 24) ^ see1);
                see2 = mix(r64(p + 32) ^ sec[2], r64(p + 40) ^ see2);
                p += 48;
                i -= 48;
            }
            seed ^= see1 ^ see2;
        }
        if (i > 16) {
            seed = mix(r64(p) ^ sec[2], r64(p + 8) ^ seed ^ sec[1]);
            if (i > 32)
                seed = mix(r64(p + 16) ^ sec[2], r64(p + 24) ^ seed);
        }
        a = r64(p + i - 16);
        b = r64(p + i - 8);
    }
    a ^= sec[1];
    b ^= seed;
    mum(a, b);
    return mix(a ^ sec[0] ^ len, b ^ sec[1]);
}

}  // namespace hash
