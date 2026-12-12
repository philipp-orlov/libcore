// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HMAC (RFC 2104) over a digest of libhash that has kBlockBytes: Sha1, Sha256, Sha512.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "crypt/random.hpp"

namespace crypto {

/// The HMAC of one message. A copy continues from the same state. The object clears its key state at its end.
///   crypto::Hmac<hash::Sha256> mac(key, keySize);
///   mac.update(data, size);
///   mac.finish(out);  // 32 bytes
template <class Digest>
class Hmac
{
public:
    /// `empty`: a digest with no data, for a digest with a size parameter (SHA-384 is hash::Sha512(48)).
    Hmac(const void* key, std::size_t keySize, const Digest& empty = Digest()) noexcept : inner_(empty), outer_(empty)
    {
        std::uint8_t block[Digest::kBlockBytes] = {};
        if (keySize > sizeof block) {
            Digest longKey = empty;
            longKey.update(key, keySize);
            longKey.finish(block);
            secureClear(&longKey, sizeof longKey);
        } else if (keySize) {
            std::memcpy(block, key, keySize);
        }
        for (std::uint8_t& b : block)
            b ^= 0x36;
        inner_.update(block, sizeof block);
        for (std::uint8_t& b : block)
            b ^= 0x36 ^ 0x5c;
        outer_.update(block, sizeof block);
        secureClear(block, sizeof block);
    }
    ~Hmac()
    {
        secureClear(&inner_, sizeof inner_);
        secureClear(&outer_, sizeof outer_);
    }

    std::size_t digestBytes() const noexcept { return inner_.digestBytes(); }
    void update(const void* data, std::size_t size) noexcept { inner_.update(data, size); }
    /// Writes digestBytes() bytes. The object is not usable after it, except to copy over.
    void finish(std::uint8_t* out) noexcept
    {
        std::uint8_t digest[Digest::kBlockBytes];
        inner_.finish(digest);
        outer_.update(digest, inner_.digestBytes());
        outer_.finish(out);
        secureClear(digest, sizeof digest);
    }

private:
    Digest inner_, outer_;
};

}  // namespace crypto
