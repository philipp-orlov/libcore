// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// RSA signature verification: RSASSA-PKCS1-v1_5 (RFC 8017) with SHA-256 or SHA-512. There is no RSA signing.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

inline constexpr std::size_t kRsaMinBits = 2048;
inline constexpr std::size_t kRsaMaxBits = 8192;

enum class RsaDigest { Sha256, Sha512 };

/// Whether `signature` is the signature of `message` for the public key (`modulus`, `exponent`). Each number has its
/// highest byte first; zero bytes before the modulus and the exponent are permitted. False when the modulus is not
/// 2048 to 8192 bits, when the exponent is even, less than 3 or longer than 64 bits, when the signature is not as
/// long as the modulus, and when the padding is not exactly the one of RFC 8017. The time depends on the key and the
/// signature, which are not secret.
bool rsaVerify(const std::uint8_t* modulus, std::size_t modulusSize, const std::uint8_t* exponent,
               std::size_t exponentSize, RsaDigest digest, const void* message, std::size_t messageSize,
               const std::uint8_t* signature, std::size_t signatureSize) noexcept;

}  // namespace crypto
