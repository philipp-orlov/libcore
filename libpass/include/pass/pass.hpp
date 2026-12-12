// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// libpass: password hashing with no library of its own underneath. Argon2 (RFC 9106: Argon2d, Argon2i, Argon2id,
// version 1.3) with its PHC string ($argon2id$v=19$m=...,t=...,p=...$salt$hash), bcrypt ($2b$ and the $2a$ and
// $2y$ it reads), bcrypt_pbkdf, and BLAKE2b, which Argon2 is built on. Each call allocates only Argon2's memory, for its length.
// Verification compares in constant time.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace pass {

/// BLAKE2b (RFC 7693) of `data`, `outLength` bytes (1 to 64), keyed when `key` (up to 64 bytes) is given.
std::string blake2b(std::string_view data, std::size_t outLength = 64, std::string_view key = {});

enum class Argon2Type : std::uint8_t
{
    D = 0,
    I = 1,
    Id = 2,
};

struct Argon2Params
{
    Argon2Type type = Argon2Type::Id;
    std::uint32_t memoryKiB = 65536;  ///< at least 8 per lane
    std::uint32_t passes = 2;         ///< at least 1
    std::uint32_t lanes = 1;          ///< 1 to 2^24 - 1
    std::uint32_t tagLength = 32;     ///< at least 4
};

/// The raw tag. `secret` and `associated` are Argon2's optional K and X. Throws std::invalid_argument for parameters
/// out of range, std::bad_alloc when the memory cannot be had.
std::string argon2(std::string_view password, std::string_view salt, const Argon2Params& params,
                   std::string_view secret = {}, std::string_view associated = {});
/// The PHC string of argon2(password, salt, params).
std::string argon2Encoded(std::string_view password, std::string_view salt, const Argon2Params& params);
/// Whether `encoded` (a PHC string of any Argon2 type) is the hash of `password`. False for a malformed string.
bool argon2Verify(std::string_view password, std::string_view encoded);

/// bcrypt with cost 4 to 31 and a 16-byte salt: "$2b$<cost>$<salt><hash>". The password counts up to its 72nd byte.
std::string bcrypt(std::string_view password, unsigned cost, std::string_view salt16);
/// Whether `encoded` ($2a$, $2b$ or $2y$) is the bcrypt hash of `password`.
bool bcryptVerify(std::string_view password, std::string_view encoded);

/// bcrypt_pbkdf of OpenBSD: OpenSSH makes the key and the IV of an encrypted private key file with it. `keyLength`
/// bytes (1 to 1024) from the password and the salt, with `rounds` rounds (1 or more; OpenSSH writes 16 or 24).
/// Throws std::invalid_argument for an empty password, an empty salt or a value out of range.
std::string bcryptPbkdf(std::string_view password, std::string_view salt, std::size_t keyLength, unsigned rounds);

/// Equal contents, in a time that depends on the length only.
bool constantTimeEqual(std::string_view a, std::string_view b) noexcept;

}  // namespace pass
