// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HKDF (RFC 5869) over a digest of libhash, for outputs of a few digests. The Noise protocols (WireGuard among them)
// use it with an empty `info` and BLAKE2s.
#pragma once

#include <cstddef>
#include <cstdint>

#include "crypt/hmac.hpp"

namespace crypto {

/// Fills `count` outputs of one digest each (at most 255): the blocks T(1), T(2), ... of HKDF with `salt`, the key
/// material `input` and `info`. An output can be the salt's own memory.
///   crypto::hkdf<hash::Blake2s>({chainKey, key}, chainKey, 32, shared, 32);
template <class Digest>
void hkdf(std::uint8_t* const* outputs, std::size_t count, const void* salt, std::size_t saltSize, const void* input,
          std::size_t inputSize, const void* info = nullptr, std::size_t infoSize = 0) noexcept
{
    std::uint8_t extracted[Digest::kBlockBytes], block[Digest::kBlockBytes];
    Hmac<Digest> extract(salt, saltSize);
    const std::size_t digest = extract.digestBytes();
    extract.update(input, inputSize);
    extract.finish(extracted);
    const Hmac<Digest> keyed(extracted, digest);
    for (std::size_t i = 0; i < count; ++i) {
        Hmac<Digest> expand(keyed);
        if (i)
            expand.update(block, digest);
        if (infoSize)
            expand.update(info, infoSize);
        const std::uint8_t number = std::uint8_t(i + 1);
        expand.update(&number, 1);
        expand.finish(block);
        std::memcpy(outputs[i], block, digest);
    }
    secureClear(extracted, sizeof extracted);
    secureClear(block, sizeof block);
}

}  // namespace crypto
