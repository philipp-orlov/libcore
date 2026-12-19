// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// AES-128 and AES-256 in CTR and CBC mode (FIPS 197, SP 800-38A) and in GCM (SP 800-38D), with the AES and carry-less
// multiply instructions of the processor only (AES-NI and PCLMULQDQ, ARMv8 AES and PMULL). There is no AES in
// software: a table AES leaks the key through the cache.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

/// Whether the processor has the AES and the carry-less multiply instructions. When it is false, do not make an
/// object of this header: offer no AES cipher.
bool aesAvailable() noexcept;

/// The AES-CTR stream. `crypt` continues the stream from call to call; a copy continues from the same place. The
/// object clears its key at its end.
class AesCtr
{
public:
    /// `keyBytes`: 16 or 32. `counter`: the first counter block, 16 bytes; it counts as a big-endian number.
    AesCtr(const std::uint8_t* key, std::size_t keyBytes, const std::uint8_t* counter) noexcept;
    ~AesCtr();

    /// `out` = `in` XOR the next `size` bytes of the stream. `out` can be `in`.
    void crypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept;

private:
    std::uint8_t roundKeys_[15][16];
    int rounds_;
    std::uint8_t counter_[16], block_[16];
    std::size_t left_ = 0;  ///< bytes of block_ not used yet, at its end
};

/// AES-CBC without padding: the caller pads the data to whole blocks of 16 bytes. Each call continues the chain of
/// the call before it; a copy continues from the same place. CBC gives no integrity: use it for formats that need
/// it only, and check the data in another way. The object clears its key at its end.
class AesCbc
{
public:
    /// `keyBytes`: 16 or 32. `iv`: 16 bytes.
    AesCbc(const std::uint8_t* key, std::size_t keyBytes, const std::uint8_t* iv) noexcept;
    ~AesCbc();

    /// Encrypts `size` bytes, a multiple of 16. `out` can be `in`.
    void encrypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept;
    /// Decrypts `size` bytes, a multiple of 16. `out` can be `in`.
    void decrypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept;

private:
    std::uint8_t roundKeys_[15][16];
    int rounds_;
    std::uint8_t chain_[16];  ///< the last block of ciphertext, or the iv
};

/// AES-GCM with a nonce of 12 bytes and a tag of 16 bytes. One object can seal and open many messages; each message
/// of one key needs its own nonce. A copy has the same key. The object clears its key at its end.
class AesGcm
{
public:
    /// `keyBytes`: 16 or 32.
    AesGcm(const std::uint8_t* key, std::size_t keyBytes) noexcept;
    ~AesGcm();

    /// Encrypts `in` to `out` (`size` bytes; `out` can be `in`) and writes the 16-byte tag over the associated
    /// data and the ciphertext.
    void seal(std::uint8_t* out, std::uint8_t* tag, const std::uint8_t* nonce, const void* associated,
              std::size_t associatedSize, const std::uint8_t* in, std::size_t size) const noexcept;
    /// Checks the tag, then decrypts. False for a bad tag; then it writes nothing to `out`.
    bool open(std::uint8_t* out, const std::uint8_t* nonce, const void* associated, std::size_t associatedSize,
              const std::uint8_t* in, std::size_t size, const std::uint8_t* tag) const noexcept;

private:
    void tagOf(std::uint8_t* tag, const std::uint8_t* nonce, const void* associated, std::size_t associatedSize,
               const std::uint8_t* cipher, std::size_t size) const noexcept;
    void crypt(std::uint8_t* out, const std::uint8_t* nonce, const std::uint8_t* in, std::size_t size) const noexcept;

    std::uint8_t roundKeys_[15][16];
    int rounds_;
    std::uint64_t h_[2];  ///< the hash key: AES of the zero block, as two big-endian words
};

}  // namespace crypto
