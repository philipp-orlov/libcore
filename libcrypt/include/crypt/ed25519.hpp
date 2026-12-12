// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Ed25519 (RFC 8032): a key from a seed, signing in constant time, strict verification.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

inline constexpr std::size_t kEd25519SeedBytes = 32;
inline constexpr std::size_t kEd25519PublicBytes = 32;
inline constexpr std::size_t kEd25519SignatureBytes = 64;

/// A private key. It holds the secret scalar, the prefix and the public key of a 32-byte seed, and clears them at
/// its end. A copy signs the same.
class Ed25519Key
{
public:
    /// `seed`: the 32 secret bytes of RFC 8032, the first half of the private key of an OpenSSH key file.
    explicit Ed25519Key(const std::uint8_t* seed) noexcept;
    ~Ed25519Key();

    const std::uint8_t* publicKey() const noexcept { return public_; }
    /// Writes the 64-byte signature of `message`. The same key and message give the same signature.
    void sign(std::uint8_t* signature, const void* message, std::size_t size) const noexcept;

private:
    std::uint8_t scalar_[32], prefix_[32], public_[32];
};

/// Whether `signature` (64 bytes) is the signature of `message` for `publicKey` (32 bytes). Strict: false when S is
/// not below the group order, and when the public key or R is not in its one canonical encoding. The time depends on
/// the public key and the signature, which are not secret.
bool ed25519Verify(const std::uint8_t* publicKey, const void* message, std::size_t size,
                   const std::uint8_t* signature) noexcept;

}  // namespace crypto
