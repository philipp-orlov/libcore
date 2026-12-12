// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// ECDSA verification on the curve P-256 with SHA-256 (FIPS 186-5). There is no ECDSA signing.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

inline constexpr std::size_t kP256PointBytes = 65;

/// Whether (`r`, `s`) is the signature of `message` for `publicKey`: 65 bytes, 04 and the two coordinates (the
/// uncompressed form of SEC 1). `r` and `s` are numbers with the highest byte first; zero bytes before them are
/// permitted. False when the point is not on the curve and when r or s is not in 1 to the group order - 1. The time
/// depends on the key and the signature, which are not secret.
bool p256Verify(const std::uint8_t* publicKey, const void* message, std::size_t size, const std::uint8_t* r,
                std::size_t rSize, const std::uint8_t* s, std::size_t sSize) noexcept;

}  // namespace crypto
