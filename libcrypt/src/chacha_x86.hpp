// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// ChaCha20 and Poly1305 with AVX2 and AVX-512, chosen at run time. Data-independent, as the portable code is.
#pragma once

#include "crypt_internal.hpp"

#if (defined(__x86_64__) || defined(_M_X64)) && defined(__GNUC__)
#define CRYPT_X86_WIDE 1

namespace crypto::detail {

enum class WideLevel { None, Avx2, Avx512 };
/// What the processor and the system can do; looked up once.
WideLevel wideLevel() noexcept;
/// For tests: nothing above `most` from now on, so that one machine checks all the code. Not while others encrypt.
void limitWideLevel(WideLevel most) noexcept;

inline constexpr std::size_t kStreamBlocks = 16;  ///< the most chachaStream makes in one call

/// The next `blocks` (1 to kStreamBlocks) blocks of the key stream, for `out` with room for kStreamBlocks of them,
/// aligned to 64. Moves the 64-bit counter of `state` by `blocks`. Only with a level other than None.
void chachaStream(u8* out, u32* state, std::size_t blocks) noexcept;
/// out = in XOR stream. `out` can be `in`.
void xorBytes(u8* out, const u8* in, const u8* stream, std::size_t size) noexcept;
/// Absorbs as many of `count` whole blocks as it can (0 when the message is too short to gain) into the five 26-bit
/// limbs of `h`; returns how many.
std::size_t polyBlocksWide(u32* h, const u32* r, const u8* data, std::size_t count) noexcept;

}  // namespace crypto::detail
#endif
