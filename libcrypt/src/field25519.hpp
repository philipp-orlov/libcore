// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The field of integers modulo 2^255 - 19, for X25519 and Ed25519. An element is five limbs of 51 bits. Each
// function leaves limbs below 2^51 + 2^13, and takes limbs up to 2^52. No function branches on a value.
#pragma once

#include "crypt_internal.hpp"

namespace crypto::detail {

struct Fe
{
    u64 v[5];
};

inline constexpr u64 kMask51 = (u64(1) << 51) - 1;
inline constexpr Fe kFeZero = {{0, 0, 0, 0, 0}};
inline constexpr Fe kFeOne = {{1, 0, 0, 0, 0}};

/// One pass of carries. The carry out of the top limb comes back into the lowest limb, times 19.
inline void feCarry(Fe& r) noexcept
{
    u64 c = 0;
    for (int i = 0; i < 5; ++i) {
        r.v[i] += c;
        c = r.v[i] >> 51;
        r.v[i] &= kMask51;
    }
    r.v[0] += 19 * c;
}

inline void feAdd(Fe& r, const Fe& a, const Fe& b) noexcept
{
    for (int i = 0; i < 5; ++i)
        r.v[i] = a.v[i] + b.v[i];
    feCarry(r);
}

inline void feSub(Fe& r, const Fe& a, const Fe& b) noexcept
{
    // a + 4p - b: each limb of 4p is above each limb of b, so no limb goes below zero.
    r.v[0] = a.v[0] + 0x1fffffffffffb4u - b.v[0];
    for (int i = 1; i < 5; ++i)
        r.v[i] = a.v[i] + 0x1ffffffffffffcu - b.v[i];
    feCarry(r);
}

inline void feNeg(Fe& r, const Fe& a) noexcept { feSub(r, kFeZero, a); }

inline void feMul(Fe& r, const Fe& a, const Fe& b) noexcept
{
    const u64 a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4];
    const u64 b0 = b.v[0], b1 = b.v[1], b2 = b.v[2], b3 = b.v[3], b4 = b.v[4];
    // 2^255 = 19 (mod p): a limb product that lands at 2^255 or above comes back times 19.
    const u64 b1x = b1 * 19, b2x = b2 * 19, b3x = b3 * 19, b4x = b4 * 19;

    Wide t0 = Wide::mul(a0, b0);
    t0 += Wide::mul(a1, b4x);
    t0 += Wide::mul(a2, b3x);
    t0 += Wide::mul(a3, b2x);
    t0 += Wide::mul(a4, b1x);
    Wide t1 = Wide::mul(a0, b1);
    t1 += Wide::mul(a1, b0);
    t1 += Wide::mul(a2, b4x);
    t1 += Wide::mul(a3, b3x);
    t1 += Wide::mul(a4, b2x);
    Wide t2 = Wide::mul(a0, b2);
    t2 += Wide::mul(a1, b1);
    t2 += Wide::mul(a2, b0);
    t2 += Wide::mul(a3, b4x);
    t2 += Wide::mul(a4, b3x);
    Wide t3 = Wide::mul(a0, b3);
    t3 += Wide::mul(a1, b2);
    t3 += Wide::mul(a2, b1);
    t3 += Wide::mul(a3, b0);
    t3 += Wide::mul(a4, b4x);
    Wide t4 = Wide::mul(a0, b4);
    t4 += Wide::mul(a1, b3);
    t4 += Wide::mul(a2, b2);
    t4 += Wide::mul(a3, b1);
    t4 += Wide::mul(a4, b0);

    // Each sum is below 2^111, so each carry fits 64 bits, and 19 times the last carry does too.
    u64 c = shiftRight(t0, 51);
    t1 += c;
    c = shiftRight(t1, 51);
    t2 += c;
    c = shiftRight(t2, 51);
    t3 += c;
    c = shiftRight(t3, 51);
    t4 += c;
    c = shiftRight(t4, 51);
    u64 r0 = (t0.low() & kMask51) + c * 19;
    r.v[1] = (t1.low() & kMask51) + (r0 >> 51);
    r.v[0] = r0 & kMask51;
    r.v[2] = t2.low() & kMask51;
    r.v[3] = t3.low() & kMask51;
    r.v[4] = t4.low() & kMask51;
}

inline void feSq(Fe& r, const Fe& a) noexcept { feMul(r, a, a); }

/// `a` squared `count` times.
inline void feSqTimes(Fe& r, const Fe& a, int count) noexcept
{
    r = a;
    for (int i = 0; i < count; ++i)
        feSq(r, r);
}

/// Swaps `a` and `b` when `bit` is 1.
inline void feSwap(Fe& a, Fe& b, u64 bit) noexcept
{
    const u64 mask = maskFromBit(bit);
    for (int i = 0; i < 5; ++i) {
        const u64 x = mask & (a.v[i] ^ b.v[i]);
        a.v[i] ^= x;
        b.v[i] ^= x;
    }
}

/// `r` becomes `a` when `bit` is 1.
inline void feMove(Fe& r, const Fe& a, u64 bit) noexcept
{
    const u64 mask = maskFromBit(bit);
    for (int i = 0; i < 5; ++i)
        r.v[i] ^= mask & (r.v[i] ^ a.v[i]);
}

/// The low 255 bits of 32 little-endian bytes. A value of p or more is accepted and means the value modulo p.
inline void feFromBytes(Fe& r, const u8* s) noexcept
{
    r.v[0] = loadLe64(s) & kMask51;
    r.v[1] = (loadLe64(s + 6) >> 3) & kMask51;
    r.v[2] = (loadLe64(s + 12) >> 6) & kMask51;
    r.v[3] = (loadLe64(s + 19) >> 1) & kMask51;
    r.v[4] = (loadLe64(s + 24) >> 12) & kMask51;
}

/// The one encoding of `a`: the value below p, 32 little-endian bytes.
inline void feToBytes(u8* s, const Fe& a) noexcept
{
    Fe h = a;
    feCarry(h);
    feCarry(h);  // now each limb is below 2^51, and h is below 2p
    // q is 1 when h is p or more: then h + 19 reaches 2^255.
    u64 q = (h.v[0] + 19) >> 51;
    for (int i = 1; i < 5; ++i)
        q = (h.v[i] + q) >> 51;
    // h - q * p = h + 19 * q - q * 2^255
    u64 c = 19 * q;
    for (int i = 0; i < 5; ++i) {
        h.v[i] += c;
        c = h.v[i] >> 51;
        h.v[i] &= kMask51;
    }
    storeLe64(s, h.v[0] | (h.v[1] << 51));
    storeLe64(s + 8, (h.v[1] >> 13) | (h.v[2] << 38));
    storeLe64(s + 16, (h.v[2] >> 26) | (h.v[3] << 25));
    storeLe64(s + 24, (h.v[3] >> 39) | (h.v[4] << 12));
}

/// z^(2^250 - 1) in `r` and z^11 in `z11`: the common part of the inverse and of the square root.
inline void fePow250(Fe& r, Fe& z11, const Fe& z) noexcept
{
    Fe t, z2, z9, a5, a10, a20, a50, a100;
    feSq(z2, z);                // 2
    feSqTimes(t, z2, 2);        // 8
    feMul(z9, t, z);            // 9
    feMul(z11, z9, z2);         // 11
    feSq(t, z11);               // 22
    feMul(a5, t, z9);           // 2^5 - 1
    feSqTimes(t, a5, 5);
    feMul(a10, t, a5);          // 2^10 - 1
    feSqTimes(t, a10, 10);
    feMul(a20, t, a10);         // 2^20 - 1
    feSqTimes(t, a20, 20);
    feMul(t, t, a20);           // 2^40 - 1
    feSqTimes(t, t, 10);
    feMul(a50, t, a10);         // 2^50 - 1
    feSqTimes(t, a50, 50);
    feMul(a100, t, a50);        // 2^100 - 1
    feSqTimes(t, a100, 100);
    feMul(t, t, a100);          // 2^200 - 1
    feSqTimes(t, t, 50);
    feMul(r, t, a50);           // 2^250 - 1
}

/// 1 / z, as z^(p - 2). Zero gives zero.
inline void feInvert(Fe& r, const Fe& z) noexcept
{
    Fe t, z11;
    fePow250(t, z11, z);
    feSqTimes(t, t, 5);  // 2^255 - 32
    feMul(r, t, z11);    // 2^255 - 21
}

}  // namespace crypto::detail
