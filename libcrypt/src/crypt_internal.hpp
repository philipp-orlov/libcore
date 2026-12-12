// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// What the sources of libcrypt share: the value barrier, byte order helpers and a 128-bit product.
#pragma once

#include <cstddef>
#include <cstdint>

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace crypto::detail {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

/// Returns `v`. The compiler cannot see through it, so it cannot change the mask arithmetic after it into a branch.
inline u64 valueBarrier(u64 v) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
    return v;
#else
    volatile u64 barrier = v;
    return barrier;
#endif
}

/// All ones when `bit` is 1, zero when it is 0.
inline u64 maskFromBit(u64 bit) noexcept { return valueBarrier(0 - bit); }

inline u32 loadLe32(const u8* p) noexcept { return p[0] | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24); }
inline u64 loadLe64(const u8* p) noexcept { return loadLe32(p) | (u64(loadLe32(p + 4)) << 32); }
inline void storeLe32(u8* p, u32 v) noexcept
{
    for (int i = 0; i < 4; ++i)
        p[i] = u8(v >> (8 * i));
}
inline void storeLe64(u8* p, u64 v) noexcept
{
    for (int i = 0; i < 8; ++i)
        p[i] = u8(v >> (8 * i));
}

/// An unsigned 128-bit number: the product of two 64-bit numbers, and sums of such products.
#if defined(__SIZEOF_INT128__) && !defined(CRYPT_NO_INT128)
__extension__ typedef unsigned __int128 U128;
struct Wide
{
    U128 v;
    static Wide mul(u64 a, u64 b) noexcept { return {static_cast<U128>(a) * b}; }
    Wide& operator+=(Wide o) noexcept
    {
        v += o.v;
        return *this;
    }
    Wide& operator+=(u64 o) noexcept
    {
        v += o;
        return *this;
    }
    u64 low() const noexcept { return u64(v); }
    u64 high() const noexcept { return u64(v >> 64); }
};
#else
struct Wide
{
    u64 lo, hi;
    static Wide mul(u64 a, u64 b) noexcept
    {
        const u64 a0 = u32(a), a1 = a >> 32, b0 = u32(b), b1 = b >> 32;
        const u64 p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
        const u64 mid = (p00 >> 32) + u32(p01) + u32(p10);
        return {(mid << 32) | u32(p00), p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32)};
    }
    Wide& operator+=(Wide o) noexcept
    {
        // The carry is the top bit of a majority, not a compare, so it is arithmetic on each compiler.
        const u64 sum = lo + o.lo;
        hi += o.hi + (((lo & o.lo) | ((lo | o.lo) & ~sum)) >> 63);
        lo = sum;
        return *this;
    }
    Wide& operator+=(u64 o) noexcept { return *this += Wide{o, 0}; }
    u64 low() const noexcept { return lo; }
    u64 high() const noexcept { return hi; }
};
#endif

/// `w` shifted right by `bits` (1 to 63); the result must fit 64 bits.
inline u64 shiftRight(const Wide& w, unsigned bits) noexcept { return (w.low() >> bits) | (w.high() << (64 - bits)); }

}  // namespace crypto::detail
