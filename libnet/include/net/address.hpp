// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// IP addresses, prefixes and endpoints as values: 16 bytes and a family, compared and hashed without a sockaddr, and
// their text. No allocation except for the text.
#pragma once

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <string_view>

namespace net {

/// An IPv4 or IPv6 address, or none. An IPv4 address is the first 4 bytes, the others are zero.
struct IpAddress {
    std::uint8_t bytes[16] = {};
    std::uint8_t family = 0; ///< 4, 6, or 0 for none

    static IpAddress v4(const void* four) noexcept {
        IpAddress a;
        std::memcpy(a.bytes, four, 4);
        a.family = 4;
        return a;
    }
    static IpAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) noexcept {
        const std::uint8_t four[4] = {a, b, c, d};
        return v4(four);
    }
    static IpAddress v6(const void* sixteen) noexcept {
        IpAddress a;
        std::memcpy(a.bytes, sixteen, 16);
        a.family = 6;
        return a;
    }
    /// From the 16-byte form, where ::ffff:a.b.c.d means the IPv4 address.
    static IpAddress fromMapped(const void* sixteen) noexcept;
    /// False when `text` is not an address (a name, a prefix, a zone).
    static bool parse(std::string_view text, IpAddress& out) noexcept;

    void toMapped(std::uint8_t* sixteen) const noexcept;
    std::string text() const;
    explicit operator bool() const noexcept { return family != 0; }
    bool is4() const noexcept { return family == 4; }
    bool is6() const noexcept { return family == 6; }
    int bits() const noexcept { return family == 4 ? 32 : 128; }
    bool isLoopback() const noexcept;
    bool isLinkLocal() const noexcept; ///< 169.254.0.0/16 or fe80::/10
    bool isMulticast() const noexcept;
    friend bool operator==(const IpAddress& a, const IpAddress& b) noexcept {
        return a.family == b.family && std::memcmp(a.bytes, b.bytes, 16) == 0;
    }
    friend bool operator!=(const IpAddress& a, const IpAddress& b) noexcept { return !(a == b); }
    friend bool operator<(const IpAddress& a, const IpAddress& b) noexcept {
        return a.family != b.family ? a.family < b.family : std::memcmp(a.bytes, b.bytes, 16) < 0;
    }
};

/// The addresses whose first `length` bits are those of `address`.
struct IpPrefix {
    IpAddress address;
    std::uint8_t length = 0;

    IpPrefix() = default;
    IpPrefix(const IpAddress& a, int bits) noexcept : address(a), length(static_cast<std::uint8_t>(bits)) {}
    explicit IpPrefix(const IpAddress& single) noexcept : IpPrefix(single, single.bits()) {}
    /// "10.0.0.0/8", or an address alone for that one address.
    static bool parse(std::string_view text, IpPrefix& out) noexcept;

    std::string text() const;
    bool contains(const IpAddress& a) const noexcept;
    IpPrefix masked() const noexcept; ///< with the bits after `length` cleared
    bool isSingle() const noexcept { return length == address.bits(); }
    friend bool operator==(const IpPrefix& a, const IpPrefix& b) noexcept {
        return a.length == b.length && a.address == b.address;
    }
    friend bool operator!=(const IpPrefix& a, const IpPrefix& b) noexcept { return !(a == b); }
    friend bool operator<(const IpPrefix& a, const IpPrefix& b) noexcept {
        return a.address != b.address ? a.address < b.address : a.length < b.length;
    }
};

/// An address and a port.
struct IpEndpoint {
    IpAddress address;
    std::uint16_t port = 0;

    /// "1.2.3.4:5" or "[::1]:5".
    static bool parse(std::string_view text, IpEndpoint& out) noexcept;
    /// None for a family other than IP; an IPv4-mapped IPv6 address gives the IPv4 one.
    static IpEndpoint from(const sockaddr* address) noexcept;
    /// `forV6Socket` writes an IPv4 address in its mapped form.
    socklen_t toSockaddr(sockaddr_storage& out, bool forV6Socket = false) const noexcept;

    std::string text() const;
    explicit operator bool() const noexcept { return bool(address); }
    friend bool operator==(const IpEndpoint& a, const IpEndpoint& b) noexcept {
        return a.port == b.port && a.address == b.address;
    }
    friend bool operator!=(const IpEndpoint& a, const IpEndpoint& b) noexcept { return !(a == b); }
    friend bool operator<(const IpEndpoint& a, const IpEndpoint& b) noexcept {
        return a.address != b.address ? a.address < b.address : a.port < b.port;
    }
};

} // namespace net

template <>
struct std::hash<net::IpAddress> {
    std::size_t operator()(const net::IpAddress& a) const noexcept {
        std::uint64_t w[2];
        std::memcpy(w, a.bytes, 16);
        std::uint64_t h = (w[0] ^ a.family) * 0x9e3779b97f4a7c15u;
        h = (h ^ (h >> 32) ^ w[1]) * 0xff51afd7ed558ccdu;
        return static_cast<std::size_t>(h ^ (h >> 33));
    }
};
template <>
struct std::hash<net::IpEndpoint> {
    std::size_t operator()(const net::IpEndpoint& e) const noexcept {
        return std::hash<net::IpAddress>()(e.address) * 31 + e.port;
    }
};
