// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "ecdsa_internal.hpp"

#include <cstring>

#include "crypt/bignum.hpp"

namespace crypto::detail {

namespace {

constexpr std::size_t kMaxBytes = 66;  // P-521

/// A point in Jacobian coordinates: (X / Z^2, Y / Z^3). Z = 0 is the point at infinity.
struct Point
{
    BigNumber x, y, z;
};

struct Curve
{
    BigModulus p;
    BigNumber b;

    /// out = 2 * a.
    void twice(Point& out, const Point& a) const noexcept
    {
        BigNumber delta, gamma, beta, alpha, t, u;
        p.multiply(delta, a.z, a.z);
        p.multiply(gamma, a.y, a.y);
        p.multiply(beta, a.x, gamma);
        p.subtract(t, a.x, delta);
        p.add(u, a.x, delta);
        p.multiply(t, t, u);
        p.add(alpha, t, t);
        p.add(alpha, alpha, t);  // 3 (X - delta)(X + delta)
        p.add(t, a.y, a.z);
        p.multiply(t, t, t);
        p.subtract(t, t, gamma);
        p.subtract(out.z, t, delta);  // (Y + Z)^2 - gamma - delta
        p.add(beta, beta, beta);
        p.add(beta, beta, beta);  // 4 beta
        p.multiply(t, alpha, alpha);
        p.subtract(t, t, beta);
        p.subtract(out.x, t, beta);  // alpha^2 - 8 beta
        p.multiply(gamma, gamma, gamma);
        p.add(gamma, gamma, gamma);
        p.add(gamma, gamma, gamma);
        p.add(gamma, gamma, gamma);  // 8 gamma^2
        p.subtract(t, beta, out.x);
        p.multiply(t, alpha, t);
        p.subtract(out.y, t, gamma);  // alpha (4 beta - X3) - 8 gamma^2
    }

    /// out = a + c.
    void add(Point& out, const Point& a, const Point& c) const noexcept
    {
        if (p.isZero(a.z)) {
            out = c;
            return;
        }
        if (p.isZero(c.z)) {
            out = a;
            return;
        }
        BigNumber z1z1, z2z2, u1, u2, s1, s2, h, r, hh, hhh, v, t;
        p.multiply(z1z1, a.z, a.z);
        p.multiply(z2z2, c.z, c.z);
        p.multiply(u1, a.x, z2z2);
        p.multiply(u2, c.x, z1z1);
        p.multiply(s1, a.y, c.z);
        p.multiply(s1, s1, z2z2);
        p.multiply(s2, c.y, a.z);
        p.multiply(s2, s2, z1z1);
        p.subtract(h, u2, u1);
        p.subtract(r, s2, s1);
        if (p.isZero(h)) {
            if (p.isZero(r)) {
                twice(out, a);  // the same point
            } else {
                out = a;  // opposite points: the sum is the point at infinity
                p.subtract(out.z, a.z, a.z);
            }
            return;
        }
        p.multiply(hh, h, h);
        p.multiply(hhh, h, hh);
        p.multiply(v, u1, hh);
        p.multiply(t, a.z, c.z);
        p.multiply(out.z, t, h);
        p.multiply(t, r, r);
        p.subtract(t, t, hhh);
        p.subtract(t, t, v);
        p.subtract(t, t, v);  // X3 = r^2 - hhh - 2 v
        p.subtract(v, v, t);
        p.multiply(v, r, v);
        p.multiply(s1, s1, hhh);
        p.subtract(out.y, v, s1);  // Y3 = r (v - X3) - s1 hhh
        out.x = t;
    }
};

/// out = the number `bytes` - 2 (the number is odd and more than 2).
void minusTwo(std::uint8_t* out, const std::uint8_t* bytes, std::size_t size) noexcept
{
    std::memcpy(out, bytes, size);
    unsigned borrow = 2;
    for (std::size_t i = size; i-- > 0 && borrow;) {
        const unsigned v = out[i];
        out[i] = std::uint8_t(v - borrow);
        borrow = v < borrow;
    }
}

/// Reads a number below 2 * modulus as a residue: it subtracts the modulus one time when it must. `bytes` has
/// `size` bytes, as `modulusBytes` has.
bool readReduced(const BigModulus& modulus, const std::uint8_t* modulusBytes, BigNumber& out, const std::uint8_t* bytes,
                 std::size_t size) noexcept
{
    if (modulus.read(out, bytes, size))
        return true;
    std::uint8_t less[kMaxBytes];
    int borrow = 0;
    for (std::size_t i = size; i-- > 0;) {
        const int v = int(bytes[i]) - int(modulusBytes[i]) - borrow;
        less[i] = std::uint8_t(v);
        borrow = v < 0;
    }
    return modulus.read(out, less, size);
}

}  // namespace

bool ecdsaVerify(const EcdsaCurve& curve, const std::uint8_t* x, const std::uint8_t* y, const std::uint8_t* hash,
                 std::size_t hashSize, const std::uint8_t* r, std::size_t rSize, const std::uint8_t* s,
                 std::size_t sSize) noexcept
{
    const std::size_t size = curve.bytes;
    Curve c;
    BigModulus n;
    if (size > kMaxBytes || hashSize > size || !c.p.set(curve.prime, size) || !n.set(curve.order, size))
        return false;

    // The signature: 0 < r < n and 0 < s < n.
    BigNumber rn, sn;
    if (!n.read(rn, r, rSize) || !n.read(sn, s, sSize) || n.isZero(rn) || n.isZero(sn))
        return false;

    // The public point: coordinates below p, and on the curve. It cannot be the point at infinity, which has no
    // coordinates. The NIST curves have a prime order, so each point on the curve is in the group.
    Point g, q, sum;
    BigNumber left, right, t;
    if (!c.p.read(q.x, x, size) || !c.p.read(q.y, y, size) || !c.p.read(c.b, curve.b, size))
        return false;
    c.p.one(q.z);
    c.p.multiply(left, q.y, q.y);
    c.p.multiply(right, q.x, q.x);
    c.p.multiply(right, right, q.x);
    c.p.subtract(right, right, q.x);
    c.p.subtract(right, right, q.x);
    c.p.subtract(right, right, q.x);
    c.p.add(right, right, c.b);
    if (!c.p.equal(left, right))
        return false;
    c.p.read(g.x, curve.baseX, size);
    c.p.read(g.y, curve.baseY, size);
    c.p.one(g.z);

    // u1 = e / s and u2 = r / s modulo n, with e the digest as a number. 1 / s = s^(n - 2).
    std::uint8_t exponent[kMaxBytes], u1[kMaxBytes], u2[kMaxBytes], wide[kMaxBytes] = {};
    BigNumber e, w;
    std::memcpy(wide + size - hashSize, hash, hashSize);
    if (!readReduced(n, curve.order, e, wide, size))
        return false;
    minusTwo(exponent, curve.order, size);
    n.power(w, sn, exponent, size);
    n.multiply(t, e, w);
    n.write(u1, t);
    n.multiply(t, rn, w);
    n.write(u2, t);

    // R = u1 G + u2 Q, with the two numbers bit by bit together.
    const std::size_t count = n.bytes();
    c.add(sum, g, q);
    Point result = g;
    c.p.subtract(result.z, g.z, g.z);  // the point at infinity
    for (std::size_t i = 0; i < count; ++i) {
        for (int bit = 7; bit >= 0; --bit) {
            c.twice(result, result);
            const int which = ((u1[i] >> bit) & 1) | (((u2[i] >> bit) & 1) << 1);
            if (which)
                c.add(result, result, which == 1 ? g : which == 2 ? q : sum);
        }
    }
    if (c.p.isZero(result.z))
        return false;

    // The signature is good when the x coordinate of R, modulo n, is r. x = X / Z^2, and 1 / Z = Z^(p - 2).
    std::uint8_t found[kMaxBytes];
    BigNumber xn;
    minusTwo(exponent, curve.prime, size);
    c.p.power(t, result.z, exponent, size);
    c.p.multiply(t, t, t);
    c.p.multiply(t, result.x, t);
    c.p.write(found, t);
    return readReduced(n, curve.order, xn, found, size) && n.equal(xn, rn);
}

}  // namespace crypto::detail
