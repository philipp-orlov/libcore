// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/ed25519.hpp"

#include <cstring>

#include "crypt/random.hpp"
#include "field25519.hpp"
#include "hash/digests.hpp"

namespace crypto {

using namespace detail;

namespace {

// ---- the curve -x^2 + y^2 = 1 + d x^2 y^2 ---------------------------------------------------------------------

constexpr Fe kD = {{0x34dca135978a3u, 0x1a8283b156ebdu, 0x5e7a26001c029u, 0x739c663a03cbbu, 0x52036cee2b6ffu}};
constexpr Fe kD2 = {{0x69b9426b2f159u, 0x35050762add7au, 0x3cf44c0038052u, 0x6738cc7407977u, 0x2406d9dc56dffu}};
constexpr Fe kSqrtM1 = {{0x61b274a0ea0b0u, 0xd5a5fc8f189du, 0x7ef5e9cbd0c60u, 0x78595a6804c9eu, 0x2b8324804fc1du}};

/// A point in extended coordinates: x = X/Z, y = Y/Z, T = XY/Z.
struct Ge
{
    Fe x, y, z, t;
};

constexpr Ge kIdentity = {kFeZero, kFeOne, kFeOne, kFeZero};
constexpr Ge kBase = {{{0x62d608f25d51au, 0x412a4b4f6592au, 0x75b7171a4b31du, 0x1ff60527118feu, 0x216936d3cd6e5u}},
                      {{0x6666666666658u, 0x4ccccccccccccu, 0x1999999999999u, 0x3333333333333u, 0x6666666666666u}},
                      kFeOne,
                      {{0x68ab3a5b7dda3u, 0xeea2a5eadbbu, 0x2af8df483c27eu, 0x332b375274732u, 0x67875f0fd78b7u}}};

/// r = p + q. The formulas are complete: they hold for each pair of points, also p = q and the identity.
void geAdd(Ge& r, const Ge& p, const Ge& q) noexcept
{
    Fe a, b, c, d, e, f, g, h, t;
    feSub(a, p.y, p.x);
    feSub(t, q.y, q.x);
    feMul(a, a, t);
    feAdd(b, p.y, p.x);
    feAdd(t, q.y, q.x);
    feMul(b, b, t);
    feMul(c, p.t, q.t);
    feMul(c, c, kD2);
    feMul(d, p.z, q.z);
    feAdd(d, d, d);
    feSub(e, b, a);
    feSub(f, d, c);
    feAdd(g, d, c);
    feAdd(h, b, a);
    feMul(r.x, e, f);
    feMul(r.y, g, h);
    feMul(r.t, e, h);
    feMul(r.z, f, g);
}

void geDouble(Ge& r, const Ge& p) noexcept
{
    Fe a, b, c, e, f, g, h, t;
    feSq(a, p.x);
    feSq(b, p.y);
    feSq(c, p.z);
    feAdd(c, c, c);
    feAdd(t, p.x, p.y);
    feSq(e, t);
    feSub(e, e, a);
    feSub(e, e, b);
    feSub(g, b, a);
    feSub(f, g, c);
    feAdd(h, a, b);
    feNeg(h, h);
    feMul(r.x, e, f);
    feMul(r.y, g, h);
    feMul(r.t, e, h);
    feMul(r.z, f, g);
}

/// r = [scalar]p, for a 256-bit little-endian scalar. Constant time: the same operations for each scalar, and each
/// table entry is read for each digit.
void geScalarMul(Ge& r, const u8* scalar, const Ge& p) noexcept
{
    Ge table[16];
    table[0] = kIdentity;
    table[1] = p;
    for (int i = 2; i < 16; ++i)
        geAdd(table[i], table[i - 1], p);

    r = kIdentity;
    Ge pick;
    for (int at = 63; at >= 0; --at) {
        for (int i = 0; i < 4; ++i)
            geDouble(r, r);
        const u64 digit = (scalar[at >> 1] >> (4 * (at & 1))) & 15;
        pick = kIdentity;
        for (u64 i = 0; i < 16; ++i) {
            const u64 same = ((i ^ digit) - 1) >> 63;  // 1 when i is the digit
            feMove(pick.x, table[i].x, same);
            feMove(pick.y, table[i].y, same);
            feMove(pick.z, table[i].z, same);
            feMove(pick.t, table[i].t, same);
        }
        geAdd(r, r, pick);
    }
    secureClear(table, sizeof table);
    secureClear(&pick, sizeof pick);
}

/// The 32-byte encoding: y, with the lowest bit of x in the top bit.
void geEncode(u8* s, const Ge& p) noexcept
{
    Fe zInverse, x, y;
    u8 xBytes[32];
    feInvert(zInverse, p.z);
    feMul(x, p.x, zInverse);
    feMul(y, p.y, zInverse);
    feToBytes(s, y);
    feToBytes(xBytes, x);
    s[31] ^= u8((xBytes[0] & 1) << 7);
    secureClear(&zInverse, sizeof zInverse);
    secureClear(&x, sizeof x);
    secureClear(&y, sizeof y);
    secureClear(xBytes, sizeof xBytes);
}

bool feEqual(const Fe& a, const Fe& b) noexcept
{
    u8 x[32], y[32];
    feToBytes(x, a);
    feToBytes(y, b);
    return equalConstantTime(x, y, 32);
}

/// The point of an encoding. False when the encoding is not canonical or is not a point of the curve. Not constant
/// time: for public keys only.
bool geDecode(Ge& p, const u8* s) noexcept
{
    Fe y;
    u8 check[32];
    feFromBytes(y, s);
    feToBytes(check, y);
    check[31] |= u8(s[31] & 0x80);
    if (!equalConstantTime(check, s, 32))
        return false;  // y was p or more

    // x^2 = u / v, with u = y^2 - 1 and v = d y^2 + 1. The candidate root is u v^3 (u v^7)^((p - 5) / 8).
    Fe u, v, v3, x, t, z11;
    feSq(t, y);
    feSub(u, t, kFeOne);
    feMul(v, t, kD);
    feAdd(v, v, kFeOne);
    feSq(v3, v);
    feMul(v3, v3, v);
    feSq(x, v3);
    feMul(x, x, v);
    feMul(x, x, u);
    Fe power;
    fePow250(power, z11, x);
    feSqTimes(power, power, 2);
    feMul(x, power, x);  // (u v^7)^(2^252 - 3)
    feMul(x, x, v3);
    feMul(x, x, u);
    feSq(t, x);
    feMul(t, t, v);
    if (!feEqual(t, u)) {
        Fe minusU;
        feNeg(minusU, u);
        if (!feEqual(t, minusU))
            return false;  // u / v is not a square
        feMul(x, x, kSqrtM1);
    }
    u8 xBytes[32];
    feToBytes(xBytes, x);
    const u8 sign = u8(s[31] >> 7);
    if (feEqual(x, kFeZero) && sign)
        return false;
    if ((xBytes[0] & 1) != sign)
        feNeg(x, x);
    p.x = x;
    p.y = y;
    p.z = kFeOne;
    feMul(p.t, x, y);
    return true;
}

// ---- scalars modulo the group order L ---------------------------------------------------------------------------

constexpr u64 kL[4] = {0x5812631a5cf5d3edu, 0x14def9dea2f79cd6u, 0x0000000000000000u, 0x1000000000000000u};

/// Subtracts L from `r` when `r` is L or more. Returns 1 when it subtracted.
u64 scSubtractOrder(u64* r) noexcept
{
    u64 t[4], borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const u64 d = r[i] - kL[i] - borrow;
        borrow = ((~r[i] & kL[i]) | (~(r[i] ^ kL[i]) & d)) >> 63;
        t[i] = d;
    }
    const u64 keep = maskFromBit(borrow);
    for (int i = 0; i < 4; ++i)
        r[i] = (r[i] & keep) | (t[i] & ~keep);
    return 1 - borrow;
}

/// `out` = the 512-bit number `wide` modulo L. One bit a step: the remainder doubles, takes the bit, and loses L when
/// it reaches L. The steps do not depend on the value.
void scReduce(u8* out, const u64* wide) noexcept
{
    u64 r[4] = {0, 0, 0, 0};
    for (int at = 511; at >= 0; --at) {
        const u64 bit = (wide[at >> 6] >> (at & 63)) & 1;
        r[3] = (r[3] << 1) | (r[2] >> 63);
        r[2] = (r[2] << 1) | (r[1] >> 63);
        r[1] = (r[1] << 1) | (r[0] >> 63);
        r[0] = (r[0] << 1) | bit;
        scSubtractOrder(r);
    }
    for (int i = 0; i < 4; ++i)
        storeLe64(out + 8 * i, r[i]);
    secureClear(r, sizeof r);
}

/// `out` = the 64 little-endian bytes `hash` modulo L.
void scFromHash(u8* out, const u8* hash) noexcept
{
    u64 wide[8];
    for (int i = 0; i < 8; ++i)
        wide[i] = loadLe64(hash + 8 * i);
    scReduce(out, wide);
    secureClear(wide, sizeof wide);
}

/// `out` = (a * b + c) mod L, each of 32 little-endian bytes.
void scMulAdd(u8* out, const u8* a, const u8* b, const u8* c) noexcept
{
    u64 x[4], y[4], wide[8] = {};
    for (int i = 0; i < 4; ++i) {
        x[i] = loadLe64(a + 8 * i);
        y[i] = loadLe64(b + 8 * i);
        wide[i] = loadLe64(c + 8 * i);
    }
    for (int i = 0; i < 4; ++i) {
        u64 carry = 0;
        for (int j = 0; j < 4; ++j) {
            Wide t = Wide::mul(x[i], y[j]);
            t += wide[i + j];
            t += carry;
            wide[i + j] = t.low();
            carry = t.high();
        }
        wide[i + 4] = carry;
    }
    scReduce(out, wide);
    secureClear(x, sizeof x);
    secureClear(y, sizeof y);
    secureClear(wide, sizeof wide);
}

}  // namespace

Ed25519Key::Ed25519Key(const std::uint8_t* seed) noexcept
{
    u8 h[64];
    hash::Sha512 digest;
    digest.update(seed, 32);
    digest.finish(h);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    std::memcpy(scalar_, h, 32);
    std::memcpy(prefix_, h + 32, 32);
    Ge a;
    geScalarMul(a, scalar_, kBase);
    geEncode(public_, a);
    secureClear(h, sizeof h);
    secureClear(&digest, sizeof digest);
    secureClear(&a, sizeof a);
}

Ed25519Key::~Ed25519Key()
{
    secureClear(scalar_, sizeof scalar_);
    secureClear(prefix_, sizeof prefix_);
}

void Ed25519Key::sign(std::uint8_t* signature, const void* message, std::size_t size) const noexcept
{
    u8 h[64], r[32], k[32];
    hash::Sha512 nonce;
    nonce.update(prefix_, 32);
    nonce.update(message, size);
    nonce.finish(h);
    scFromHash(r, h);

    Ge point;
    geScalarMul(point, r, kBase);
    geEncode(signature, point);

    hash::Sha512 challenge;
    challenge.update(signature, 32);
    challenge.update(public_, 32);
    challenge.update(message, size);
    challenge.finish(h);
    scFromHash(k, h);
    scMulAdd(signature + 32, k, scalar_, r);

    secureClear(h, sizeof h);
    secureClear(r, sizeof r);
    secureClear(&nonce, sizeof nonce);
    secureClear(&point, sizeof point);
}

bool ed25519Verify(const std::uint8_t* publicKey, const void* message, std::size_t size,
                   const std::uint8_t* signature) noexcept
{
    u64 s[4];
    for (int i = 0; i < 4; ++i)
        s[i] = loadLe64(signature + 32 + 8 * i);
    if (scSubtractOrder(s))
        return false;  // S is L or more
    Ge a;
    if (!geDecode(a, publicKey))
        return false;

    u8 h[64], k[32], check[32];
    hash::Sha512 challenge;
    challenge.update(signature, 32);
    challenge.update(publicKey, 32);
    challenge.update(message, size);
    challenge.finish(h);
    scFromHash(k, h);

    // R must be [S]B - [k]A. The bytes are compared, so an R that is not canonical fails.
    Ge sb, ka;
    feNeg(a.x, a.x);
    feNeg(a.t, a.t);
    geScalarMul(sb, signature + 32, kBase);
    geScalarMul(ka, k, a);
    geAdd(sb, sb, ka);
    geEncode(check, sb);
    return equalConstantTime(check, signature, 32);
}

}  // namespace crypto
