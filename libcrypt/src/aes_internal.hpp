// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The AES block function on the instructions of the processor, for the modes of aes.cpp.
#pragma once

#include "crypt_internal.hpp"

namespace crypto::detail {

/// `rounds` + 1 round keys: 11 for AES-128, 15 for AES-256.
struct AesKey
{
    u8 round[15][16];
    int rounds;
};

void aesExpandKey(AesKey& key, const u8* bytes, std::size_t size) noexcept;
/// Encrypts `blocks` blocks of 16 bytes, each alone (ECB). `out` can be `in`.
void aesEncryptBlocks(const AesKey& key, u8* out, const u8* in, std::size_t blocks) noexcept;
/// Decrypts `blocks` blocks of 16 bytes, each alone (ECB). `out` can be `in`.
void aesDecryptBlocks(const AesKey& key, u8* out, const u8* in, std::size_t blocks) noexcept;

}  // namespace crypto::detail
