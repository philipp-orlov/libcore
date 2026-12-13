// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// ML-KEM-768 (FIPS 203): key generation, encapsulation and decapsulation. The secret key is the decapsulation key
// of FIPS 203. No function has a branch, an array index or a division that depends on a secret.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

inline constexpr std::size_t kMlkem768PublicBytes = 1184;  ///< the encapsulation key
inline constexpr std::size_t kMlkem768SecretBytes = 2400;  ///< the decapsulation key
inline constexpr std::size_t kMlkem768CipherBytes = 1088;
inline constexpr std::size_t kMlkemSeedBytes = 64;         ///< d and z of FIPS 203
inline constexpr std::size_t kMlkemMessageBytes = 32;
inline constexpr std::size_t kMlkemSharedBytes = 32;

/// Makes the key pair of `seed` (ML-KEM.KeyGen_internal: d, then z). The seed is as secret as the secret key.
/// Each function below is false when the matrix needs more than 280 samples for one entry. FIPS 203 appendix B gives
/// the probability: less than 2^-260.
bool mlkem768KeyFromSeed(std::uint8_t* publicKey, std::uint8_t* secretKey, const std::uint8_t* seed) noexcept;

/// Makes a key pair from the random source of the system.
bool mlkem768Generate(std::uint8_t* publicKey, std::uint8_t* secretKey) noexcept;

/// Makes a shared secret and its ciphertext for `publicKey`. False when the public key has a number that is not
/// less than the modulus (the modulus check of FIPS 203).
bool mlkem768Encapsulate(std::uint8_t* cipher, std::uint8_t* shared, const std::uint8_t* publicKey) noexcept;

/// The same with the given random message of 32 bytes (ML-KEM.Encaps_internal): for tests.
bool mlkem768EncapsulateWith(std::uint8_t* cipher, std::uint8_t* shared, const std::uint8_t* publicKey,
                             const std::uint8_t* message) noexcept;

/// Gives the shared secret of `cipher`. A ciphertext that was not made for the key gives a secret that only the
/// owner of the key can calculate, in the same time (implicit rejection). False when the hash in the secret key is
/// not the hash of its public key (the hash check of FIPS 203).
bool mlkem768Decapsulate(std::uint8_t* shared, const std::uint8_t* secretKey, const std::uint8_t* cipher) noexcept;

}  // namespace crypto
