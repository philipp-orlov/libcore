// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// AES-128 and AES-256 in CTR mode (FIPS 197, SP 800-38A), with the AES instructions of the processor only (AES-NI,
// ARMv8 AES). There is no AES in software: a table AES leaks the key through the cache.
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

}  // namespace crypto
