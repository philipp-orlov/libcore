// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// X25519 (RFC 7748): the Diffie-Hellman function on Curve25519, with the Montgomery ladder. Constant time.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

inline constexpr std::size_t kX25519Bytes = 32;  ///< the size of a private key, a public key and a shared secret

/// The public key (32 bytes) of `privateKey` (32 random bytes; the function clamps them).
void x25519Public(std::uint8_t* publicKey, const std::uint8_t* privateKey) noexcept;

/// The shared secret (32 bytes) of `privateKey` and the public key of the peer. False when the secret is all zero:
/// the peer sent a point of low order, and the caller must end the key exchange.
bool x25519(std::uint8_t* shared, const std::uint8_t* privateKey, const std::uint8_t* peerPublic) noexcept;

}  // namespace crypto
