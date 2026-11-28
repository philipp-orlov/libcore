// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// MD5 (RFC 1321), for checksums and old protocols only: it is not collision resistant. One block function written so
// that the compiler keeps the short dependency chain of each step; no allocation. A copy of an `Md5` continues from
// the same state.
#pragma once

#include <cstddef>
#include <cstdint>

namespace hash {

class Md5
{
public:
    static constexpr std::size_t kDigestBytes = 16;

    void update(const void* data, std::size_t size) noexcept;
    /// Writes the 16 bytes of the digest. The object is not usable after this, except to copy over.
    void finish(std::uint8_t out[kDigestBytes]) noexcept;

private:
    std::uint32_t state_[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
    std::uint64_t bytes_ = 0;
    std::uint8_t pending_[64];
};

}  // namespace hash
