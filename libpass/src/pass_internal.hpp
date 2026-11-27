// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace pass::detail {

inline std::uint64_t load64(const std::uint8_t* p)
{
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i)
        v = (v << 8) | p[i];
    return v;
}
inline void store64(std::uint8_t* p, std::uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        p[i] = std::uint8_t(v >> (8 * i));
}
inline void store32(std::uint8_t* p, std::uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        p[i] = std::uint8_t(v >> (8 * i));
}

/// BLAKE2b in steps, for Argon2's H and H'.
struct Blake2b
{
    std::uint64_t h[8];
    std::uint64_t t[2];
    std::uint8_t buffer[128];
    std::size_t filled = 0;
    std::size_t out = 64;

    void init(std::size_t outLength, std::string_view key = {});
    void update(const void* data, std::size_t size);
    void update32(std::uint32_t v)
    {
        std::uint8_t b[4];
        store32(b, v);
        update(b, 4);
    }
    void final(std::uint8_t* output);

private:
    void compress(const std::uint8_t* block, bool last);
};

/// Standard base64 without padding (the PHC strings), and back; false for bad text.
std::string base64NoPad(std::string_view bytes);
bool unbase64NoPad(std::string_view text, std::string& out);

}  // namespace pass::detail
