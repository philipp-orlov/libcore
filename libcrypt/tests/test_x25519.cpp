// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// X25519 against the vectors of RFC 7748, sections 5.2 and 6.1.
#include <cstring>
#include <string>

#include "crypt/x25519.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::hex;
using crypt_test::unhex;

namespace {

std::string dh(const char* scalar, const char* point)
{
    std::uint8_t out[32];
    CHECK(crypto::x25519(out, unhex(scalar).data(), unhex(point).data()));
    return hex(out, 32);
}

}  // namespace

TEST(rfc7748Vectors)
{
    CHECK_EQ(dh("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
             std::string("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
    // The top bit of this u-coordinate is set: the function must ignore it.
    CHECK_EQ(dh("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
             std::string("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"));
}

TEST(rfc7748Iterated)
{
    std::uint8_t k[32] = {9}, u[32] = {9}, next[32];
    for (int i = 1; i <= 1000; ++i) {
        CHECK(crypto::x25519(next, k, u));
        std::memcpy(u, k, 32);
        std::memcpy(k, next, 32);
        if (i == 1)
            CHECK_EQ(hex(k, 32), std::string("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
    }
    CHECK_EQ(hex(k, 32), std::string("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
}

TEST(rfc7748DiffieHellman)
{
    const auto a = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto b = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    std::uint8_t pa[32], pb[32], sa[32], sb[32];
    crypto::x25519Public(pa, a.data());
    crypto::x25519Public(pb, b.data());
    CHECK_EQ(hex(pa, 32), std::string("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    CHECK_EQ(hex(pb, 32), std::string("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    CHECK(crypto::x25519(sa, a.data(), pb));
    CHECK(crypto::x25519(sb, b.data(), pa));
    CHECK_EQ(hex(sa, 32), std::string("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
    CHECK_EQ(hex(sb, 32), hex(sa, 32));
}

TEST(lowOrderPointFails)
{
    // The points of order 1, 2 (u = 0), 4 (u = 1) and two of order 8 give the all-zero secret.
    const char* points[] = {"0000000000000000000000000000000000000000000000000000000000000000",
                            "0100000000000000000000000000000000000000000000000000000000000000",
                            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
                            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"};
    const auto k = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    for (const char* point : points) {
        std::uint8_t out[32];
        CHECK(!crypto::x25519(out, k.data(), unhex(point).data()));
    }
}

int main() { return tst::runAll("crypt_x25519"); }
