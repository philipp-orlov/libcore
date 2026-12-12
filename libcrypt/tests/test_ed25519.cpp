// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Ed25519 against the vectors of RFC 8032, section 7.1, and the strict rules of verification.
#include <cstring>
#include <string>

#include "crypt/ed25519.hpp"
#include "crypt/random.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::Bytes;
using crypt_test::hex;
using crypt_test::unhex;

namespace {

struct Vector
{
    const char *seed, *publicKey, *message, *signature;
};

const Vector kVectors[] = {
    {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24"
     "655141438e7a100b"},
    {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aee"
     "b00d291612bb0c00"},
    {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28d"
     "c027beceea1ec40a"},
};

// The group order L, little-endian.
const char* kOrder = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

}  // namespace

TEST(rfc8032Vectors)
{
    for (const Vector& v : kVectors) {
        const Bytes message = unhex(v.message);
        const crypto::Ed25519Key key(unhex(v.seed).data());
        CHECK_EQ(hex(key.publicKey(), 32), std::string(v.publicKey));
        std::uint8_t signature[64];
        key.sign(signature, message.data(), message.size());
        CHECK_EQ(hex(signature, 64), std::string(v.signature));
        CHECK(crypto::ed25519Verify(key.publicKey(), message.data(), message.size(), signature));
    }
}

TEST(changedInputFails)
{
    std::uint8_t seed[32], message[100], signature[64];
    crypto::randomBytes(seed, sizeof seed);
    crypto::randomBytes(message, sizeof message);
    const crypto::Ed25519Key key(seed);
    const crypto::Ed25519Key copy = key;
    copy.sign(signature, message, sizeof message);
    CHECK(crypto::ed25519Verify(key.publicKey(), message, sizeof message, signature));
    for (std::size_t i = 0; i < 64; ++i) {
        signature[i] ^= 1;
        CHECK(!crypto::ed25519Verify(key.publicKey(), message, sizeof message, signature));
        signature[i] ^= 1;
    }
    message[50] ^= 1;
    CHECK(!crypto::ed25519Verify(key.publicKey(), message, sizeof message, signature));
    message[50] ^= 1;
    std::uint8_t other[32];
    std::memcpy(other, key.publicKey(), 32);
    other[0] ^= 1;
    CHECK(!crypto::ed25519Verify(other, message, sizeof message, signature));
}

TEST(scalarNotBelowOrderFails)
{
    // S + L is the same scalar modulo L. A verifier that does not compare S with L accepts it.
    const Vector& v = kVectors[1];
    Bytes signature = unhex(v.signature);
    const Bytes order = unhex(kOrder), publicKey = unhex(v.publicKey), message = unhex(v.message);
    unsigned carry = 0;
    for (std::size_t i = 0; i < 32; ++i) {
        const unsigned sum = signature[32 + i] + order[i] + carry;
        signature[32 + i] = std::uint8_t(sum);
        carry = sum >> 8;
    }
    CHECK_EQ(carry, 0u);
    CHECK(!crypto::ed25519Verify(publicKey.data(), message.data(), message.size(), signature.data()));
    // S = L, with any R.
    std::memcpy(signature.data() + 32, order.data(), 32);
    CHECK(!crypto::ed25519Verify(publicKey.data(), message.data(), message.size(), signature.data()));
}

TEST(badPublicKeyFails)
{
    const Bytes signature = unhex(kVectors[0].signature);
    // y = p (not canonical for y = 0), y = 2^255 - 1, x = 0 with the sign bit, and a y with no x on the curve.
    const char* keys[] = {"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                          "0100000000000000000000000000000000000000000000000000000000000080",
                          "0200000000000000000000000000000000000000000000000000000000000000"};
    for (const char* key : keys)
        CHECK(!crypto::ed25519Verify(unhex(key).data(), nullptr, 0, signature.data()));
}

int main() { return tst::runAll("crypt_ed25519"); }
