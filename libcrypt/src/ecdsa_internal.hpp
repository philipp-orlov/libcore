// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// ECDSA verification (FIPS 186-5) on a curve y^2 = x^3 - 3x + b over a prime field: the NIST curves.
// WARNING: For verification only. The time depends on each value, so this code must not see a private key.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto::detail {

/// A curve. Each number has `bytes` bytes, the highest byte first.
struct EcdsaCurve
{
    std::size_t bytes;
    const std::uint8_t *prime, *order, *b, *baseX, *baseY;
};

/// Whether (`r`, `s`) is the signature of the digest `hash` for the public point (`x`, `y`). `x` and `y` have
/// `curve.bytes` bytes; `r` and `s` are numbers with the highest byte first. `hashSize` is not more than the count
/// of bytes of the order, and less than it when the bit count of the order is not a multiple of 8.
bool ecdsaVerify(const EcdsaCurve& curve, const std::uint8_t* x, const std::uint8_t* y, const std::uint8_t* hash,
                 std::size_t hashSize, const std::uint8_t* r, std::size_t rSize, const std::uint8_t* s,
                 std::size_t sSize) noexcept;

}  // namespace crypto::detail
