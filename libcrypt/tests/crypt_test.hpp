// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Helpers of the libcrypt tests: bytes from and to hexadecimal text.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace crypt_test {

using Bytes = std::vector<std::uint8_t>;

inline Bytes unhex(std::string_view text)
{
    auto digit = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
    Bytes out;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2)
        out.push_back(std::uint8_t(digit(text[i]) * 16 + digit(text[i + 1])));
    return out;
}

inline std::string hex(const std::uint8_t* data, std::size_t size)
{
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(kDigits[data[i] >> 4]);
        out.push_back(kDigits[data[i] & 15]);
    }
    return out;
}

inline std::string hex(const Bytes& bytes) { return hex(bytes.data(), bytes.size()); }

}  // namespace crypt_test
