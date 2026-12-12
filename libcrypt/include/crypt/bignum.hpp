// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Arithmetic modulo an odd number of up to 8192 bits, for RSA and ECDSA verification. No allocation.
// WARNING: For public values only. The time of each function depends on the values, so a secret leaks.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

/// A number of up to 8192 bits: 64-bit words, the lowest first. A BigModulus uses only as many words as it has.
struct BigNumber
{
    static constexpr std::size_t kMaxWords = 128;
    std::uint64_t word[kMaxWords];
};

/// An odd modulus and the arithmetic modulo it. Each BigNumber that its functions give and take is a residue in the
/// Montgomery form of this modulus: read() makes one from bytes and write() gives the bytes back.
class BigModulus
{
public:
    /// `bytes`: the modulus, the highest byte first; zero bytes before it are permitted. False when it is even,
    /// less than 3 or longer than 8192 bits.
    bool set(const std::uint8_t* bytes, std::size_t size) noexcept;
    std::size_t bits() const noexcept { return bits_; }
    /// The count of bytes that holds each residue.
    std::size_t bytes() const noexcept { return (bits_ + 7) / 8; }

    /// `bytes`: a number, the highest byte first. False when it is not less than the modulus.
    bool read(BigNumber& out, const std::uint8_t* bytes, std::size_t size) const noexcept;
    /// Writes `a` as bytes() bytes, the highest byte first.
    void write(std::uint8_t* out, const BigNumber& a) const noexcept;

    void one(BigNumber& out) const noexcept;
    bool isZero(const BigNumber& a) const noexcept;
    bool equal(const BigNumber& a, const BigNumber& b) const noexcept;
    /// `out` can be `a` or `b` in each function below.
    void add(BigNumber& out, const BigNumber& a, const BigNumber& b) const noexcept;
    void subtract(BigNumber& out, const BigNumber& a, const BigNumber& b) const noexcept;
    void multiply(BigNumber& out, const BigNumber& a, const BigNumber& b) const noexcept;
    /// `exponent`: a number, the highest byte first.
    void power(BigNumber& out, const BigNumber& base, const std::uint8_t* exponent, std::size_t size) const noexcept;

private:
    BigNumber modulus_, one_, square_;  ///< the modulus; R and R * R modulo it, with R = 2^(64 * words_)
    std::uint64_t inverse_ = 0;         ///< -1 / modulus modulo 2^64
    std::size_t words_ = 0, bits_ = 0;
};

}  // namespace crypto
