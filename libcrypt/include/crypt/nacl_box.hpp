// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The box of NaCl: curve25519-xsalsa20-poly1305, and its secret-key half. A sealed message is the 16-byte tag, then the
// ciphertext. Constant time. No allocation.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

inline constexpr std::size_t kBoxKeyBytes = 32;
inline constexpr std::size_t kBoxNonceBytes = 24;
inline constexpr std::size_t kBoxOverhead = 16;  ///< what sealing adds

/// The key that two parties share for boxes (crypto_box_beforenm). False when `peerPublic` is a point of small order.
bool boxSharedKey(std::uint8_t* shared, const std::uint8_t* privateKey, const std::uint8_t* peerPublic) noexcept;

/// `out` gets size + kBoxOverhead bytes. It must not overlap `in`, or be exactly `in - kBoxOverhead`.
void boxSeal(std::uint8_t* out, const std::uint8_t* in, std::size_t size, const std::uint8_t* nonce24,
             const std::uint8_t* shared) noexcept;
/// `sealed` has `size` bytes, tag included; `out` gets size - kBoxOverhead. False, with `out` not written, when the
/// message is too short or its tag is wrong.
bool boxOpen(std::uint8_t* out, const std::uint8_t* sealed, std::size_t size, const std::uint8_t* nonce24,
             const std::uint8_t* shared) noexcept;

}  // namespace crypto
