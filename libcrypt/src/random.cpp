// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/random.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "crypt_internal.hpp"

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
// arc4random_buf is in <cstdlib>.
#else
#include <sys/random.h>
#include <unistd.h>
#endif

namespace crypto {

void randomBytes(void* out, std::size_t size) noexcept
{
#if defined(_WIN32)
    auto* p = static_cast<unsigned char*>(out);
    while (size) {
        const ULONG n = size < 0x40000000u ? ULONG(size) : 0x40000000u;
        if (BCryptGenRandom(nullptr, p, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            std::abort();
        p += n;
        size -= n;
    }
#elif defined(__APPLE__)
    arc4random_buf(out, size);
#else
    auto* p = static_cast<unsigned char*>(out);
    while (size) {
        const std::size_t n = size < 256 ? size : 256;  // getentropy gives at most 256 bytes a call
        if (getentropy(p, n) != 0)
            std::abort();
        p += n;
        size -= n;
    }
#endif
}

void secureClear(void* data, std::size_t size) noexcept
{
    if (size == 0)
        return;
#if defined(__GNUC__) || defined(__clang__)
    // After the barrier the compiler must take the memory as read, so it cannot remove the memset.
    std::memset(data, 0, size);
    __asm__ __volatile__("" : : "r"(data) : "memory");
#else
    volatile unsigned char* p = static_cast<volatile unsigned char*>(data);
    while (size--)
        *p++ = 0;
#endif
}

bool equalConstantTime(const void* a, const void* b, std::size_t size) noexcept
{
    const auto* x = static_cast<const unsigned char*>(a);
    const auto* y = static_cast<const unsigned char*>(b);
    std::uint64_t diff = 0;
    for (std::size_t i = 0; i < size; ++i)
        diff |= std::uint64_t(x[i] ^ y[i]);
    return detail::valueBarrier(diff) == 0;
}

}  // namespace crypto
