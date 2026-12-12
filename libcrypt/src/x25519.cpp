// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/x25519.hpp"

#include <cstring>
#include <initializer_list>

#include "crypt/random.hpp"
#include "field25519.hpp"

namespace crypto {

using namespace detail;

bool x25519(std::uint8_t* shared, const std::uint8_t* privateKey, const std::uint8_t* peerPublic) noexcept
{
    u8 k[32];
    std::memcpy(k, privateKey, 32);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    // The ladder of RFC 7748, section 5. (x2 : z2) is [n]P and (x3 : z3) is [n + 1]P for the bits of k read so far.
    static constexpr Fe kA24 = {{121665, 0, 0, 0, 0}};
    Fe x1, x2 = kFeOne, z2 = kFeZero, x3, z3 = kFeOne;
    feFromBytes(x1, peerPublic);
    x3 = x1;
    u64 swap = 0;
    Fe a, aa, b, bb, e, c, d, da, cb, t;
    for (int at = 254; at >= 0; --at) {
        const u64 bit = (k[at >> 3] >> (at & 7)) & 1;
        swap ^= bit;
        feSwap(x2, x3, swap);
        feSwap(z2, z3, swap);
        swap = bit;

        feAdd(a, x2, z2);
        feSq(aa, a);
        feSub(b, x2, z2);
        feSq(bb, b);
        feSub(e, aa, bb);
        feAdd(c, x3, z3);
        feSub(d, x3, z3);
        feMul(da, d, a);
        feMul(cb, c, b);
        feAdd(t, da, cb);
        feSq(x3, t);
        feSub(t, da, cb);
        feSq(t, t);
        feMul(z3, x1, t);
        feMul(x2, aa, bb);
        feMul(t, kA24, e);
        feAdd(t, aa, t);
        feMul(z2, e, t);
    }
    feSwap(x2, x3, swap);
    feSwap(z2, z3, swap);

    feInvert(z2, z2);
    feMul(x2, x2, z2);
    feToBytes(shared, x2);

    u64 any = 0;
    for (int i = 0; i < 32; ++i)
        any |= shared[i];
    secureClear(k, sizeof k);
    for (Fe* f : {&x2, &z2, &x3, &z3, &a, &aa, &b, &bb, &e, &c, &d, &da, &cb, &t})
        secureClear(f, sizeof *f);
    return valueBarrier(any) != 0;
}

void x25519Public(std::uint8_t* publicKey, const std::uint8_t* privateKey) noexcept
{
    static constexpr u8 kBase[32] = {9};
    x25519(publicKey, privateKey, kBase);  // never zero: the base point has prime order
}

}  // namespace crypto
