// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// libcrypt: the cryptographic primitives of the SSH client, in portable C++ with no library underneath. No secret
// value is used in a branch, in an array index or in a division. Nothing allocates.
//
// This header: random bytes from the system, a clear that the compiler cannot remove, a constant-time compare.
//
// The namespace is `crypto`, not `crypt`: <unistd.h> declares the function crypt().
#pragma once

#include <cstddef>

namespace crypto {

/// Fills `out` from the random source of the system (getentropy, arc4random_buf, BCryptGenRandom). Aborts the
/// process when the system gives no random bytes: no caller can continue safely without them.
void randomBytes(void* out, std::size_t size) noexcept;

/// Writes zeros over `data`. The compiler cannot remove the writes, also when `data` is not read again.
void secureClear(void* data, std::size_t size) noexcept;

/// Equal contents, in a time that depends on `size` only.
bool equalConstantTime(const void* a, const void* b, std::size_t size) noexcept;

}  // namespace crypto
