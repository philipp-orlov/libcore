// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstring>

#include "crypt/random.hpp"
#include "mini_test.hpp"

TEST(randomBytesFill)
{
    // 1024 bytes cross the 256-byte limit of getentropy. Each byte position must change between calls.
    std::uint8_t a[1024] = {}, b[1024] = {};
    crypto::randomBytes(a, sizeof a);
    crypto::randomBytes(b, sizeof b);
    CHECK(std::memcmp(a, b, sizeof a) != 0);
    for (std::size_t at = 0; at < sizeof a; at += 64) {
        std::uint8_t zero[64] = {};
        CHECK(std::memcmp(a + at, zero, 64) != 0);
    }
    crypto::randomBytes(a, 0);
}

TEST(secureClearZeros)
{
    std::uint8_t a[37];
    std::memset(a, 0xa5, sizeof a);
    crypto::secureClear(a + 1, sizeof a - 2);
    CHECK_EQ(a[0], std::uint8_t(0xa5));
    CHECK_EQ(a[36], std::uint8_t(0xa5));
    for (std::size_t i = 1; i < 36; ++i)
        CHECK_EQ(a[i], std::uint8_t(0));
}

TEST(equalConstantTimeCompares)
{
    std::uint8_t a[32], b[32];
    crypto::randomBytes(a, sizeof a);
    std::memcpy(b, a, sizeof a);
    CHECK(crypto::equalConstantTime(a, b, sizeof a));
    CHECK(crypto::equalConstantTime(a, b, 0));
    for (std::size_t i = 0; i < sizeof a; ++i) {
        b[i] ^= 0x80;
        CHECK(!crypto::equalConstantTime(a, b, sizeof a));
        b[i] ^= 0x80;
    }
}

int main() { return tst::runAll("crypt_random"); }
