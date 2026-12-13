// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// ECDSA verification on the curve P-521 with SHA-512 (FIPS 186-5). There is no ECDSA signing.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

inline constexpr std::size_t kP521PointBytes = 133;

/// As p256Verify. `publicKey`: 133 bytes, 04 and the two coordinates.
bool p521Verify(const std::uint8_t* publicKey, const void* message, std::size_t size, const std::uint8_t* r,
                std::size_t rSize, const std::uint8_t* s, std::size_t sSize) noexcept;

}  // namespace crypto
