// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/hkdf.hpp"

#include "crypt_test.hpp"
#include "hash/digests.hpp"
#include "mini_test.hpp"

using namespace crypt_test;

TEST(rfc5869)
{
    // Appendix A.1. The vector has 42 bytes; two whole outputs begin with them.
    const Bytes input(22, 0x0b), salt = unhex("000102030405060708090a0b0c"), info = unhex("f0f1f2f3f4f5f6f7f8f9");
    std::uint8_t out[64];
    std::uint8_t* const outputs[] = {out, out + 32};
    crypto::hkdf<hash::Sha256>(outputs, 2, salt.data(), salt.size(), input.data(), input.size(), info.data(), info.size());
    CHECK_EQ(hex(out, 42), std::string("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
}

TEST(saltInPlace)
{
    // The chaining key of a Noise handshake is the salt and the first output.
    std::uint8_t a[32] = {1, 2, 3}, separate[32], key1[32], key2[32];
    const std::uint8_t input[32] = {9};
    std::uint8_t* const first[] = {separate, key1};
    crypto::hkdf<hash::Blake2s>(first, 2, a, 32, input, 32);
    std::uint8_t* const second[] = {a, key2};
    crypto::hkdf<hash::Blake2s>(second, 2, a, 32, input, 32);
    CHECK_EQ(hex(a, 32), hex(separate, 32));
    CHECK_EQ(hex(key2, 32), hex(key1, 32));
}

int main() { return tst::runAll("crypt_hkdf"); }
