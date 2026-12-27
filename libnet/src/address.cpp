// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/address.hpp"

#if !defined(_WIN32)
#include <arpa/inet.h>
#endif

namespace net {

namespace {

constexpr std::uint8_t kMappedPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

bool parseNumber(std::string_view text, unsigned most, unsigned& out) noexcept {
    if (text.empty() || text.size() > 5)
        return false;
    out = 0;
    for (char c : text) {
        if (c < '0' || c > '9')
            return false;
        out = out * 10 + unsigned(c - '0');
    }
    return out <= most;
}

} // namespace

IpAddress IpAddress::fromMapped(const void* sixteen) noexcept {
    const auto* p = static_cast<const std::uint8_t*>(sixteen);
    return std::memcmp(p, kMappedPrefix, sizeof kMappedPrefix) == 0 ? v4(p + 12) : v6(p);
}

void IpAddress::toMapped(std::uint8_t* sixteen) const noexcept {
    if (family == 4) {
        std::memcpy(sixteen, kMappedPrefix, sizeof kMappedPrefix);
        std::memcpy(sixteen + 12, bytes, 4);
    } else {
        std::memcpy(sixteen, bytes, 16);
    }
}

bool IpAddress::parse(std::string_view text, IpAddress& out) noexcept {
    char buffer[INET6_ADDRSTRLEN];
    if (text.empty() || text.size() >= sizeof buffer)
        return false;
    std::memcpy(buffer, text.data(), text.size());
    buffer[text.size()] = 0;
    IpAddress a;
    a.family = text.find(':') == std::string_view::npos ? 4 : 6;
    if (::inet_pton(a.family == 4 ? AF_INET : AF_INET6, buffer, a.bytes) != 1)
        return false;
    out = a;
    return true;
}

std::string IpAddress::text() const {
    char buffer[INET6_ADDRSTRLEN] = "";
    if (family)
        ::inet_ntop(family == 4 ? AF_INET : AF_INET6, bytes, buffer, sizeof buffer);
    return buffer;
}

bool IpAddress::isLoopback() const noexcept {
    static const std::uint8_t kOne[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return family == 4 ? bytes[0] == 127 : family == 6 && std::memcmp(bytes, kOne, 16) == 0;
}

bool IpAddress::isLinkLocal() const noexcept {
    return family == 4 ? bytes[0] == 169 && bytes[1] == 254 : family == 6 && bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
}

bool IpAddress::isMulticast() const noexcept {
    return family == 4 ? (bytes[0] & 0xf0) == 0xe0 : family == 6 && bytes[0] == 0xff;
}

bool IpPrefix::parse(std::string_view text, IpPrefix& out) noexcept {
    const std::size_t slash = text.find('/');
    IpAddress address;
    if (!IpAddress::parse(text.substr(0, slash), address))
        return false;
    unsigned bits = unsigned(address.bits());
    if (slash != std::string_view::npos && !parseNumber(text.substr(slash + 1), bits, bits))
        return false;
    out = IpPrefix(address, int(bits));
    return true;
}

std::string IpPrefix::text() const { return address.text() + "/" + std::to_string(length); }

bool IpPrefix::contains(const IpAddress& a) const noexcept {
    if (a.family != address.family || !a.family)
        return false;
    const int whole = length / 8, rest = length % 8;
    return std::memcmp(a.bytes, address.bytes, std::size_t(whole)) == 0 &&
           (rest == 0 || ((a.bytes[whole] ^ address.bytes[whole]) >> (8 - rest)) == 0);
}

IpPrefix IpPrefix::masked() const noexcept {
    IpPrefix out = *this;
    for (int i = 0; i < 16; ++i) {
        const int keep = length - 8 * i;
        if (keep <= 0)
            out.address.bytes[i] = 0;
        else if (keep < 8)
            out.address.bytes[i] &= std::uint8_t(0xff00 >> keep);
    }
    return out;
}

bool IpEndpoint::parse(std::string_view text, IpEndpoint& out) noexcept {
    const std::size_t colon = text.rfind(':');
    unsigned port = 0;
    IpEndpoint e;
    if (colon == std::string_view::npos || !parseNumber(text.substr(colon + 1), 65535, port))
        return false;
    std::string_view host = text.substr(0, colon);
    const bool bracketed = host.size() > 2 && host.front() == '[' && host.back() == ']';
    if (bracketed)
        host = host.substr(1, host.size() - 2);
    if (!IpAddress::parse(host, e.address) || e.address.is6() != bracketed)
        return false;
    e.port = std::uint16_t(port);
    out = e;
    return true;
}

IpEndpoint IpEndpoint::from(const sockaddr* address) noexcept {
    IpEndpoint e;
    if (address->sa_family == AF_INET) {
        const auto* a = reinterpret_cast<const sockaddr_in*>(address);
        e.address = IpAddress::v4(&a->sin_addr);
        e.port = ntohs(a->sin_port);
    } else if (address->sa_family == AF_INET6) {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(address);
        e.address = IpAddress::fromMapped(&a->sin6_addr);
        e.port = ntohs(a->sin6_port);
    }
    return e;
}

socklen_t IpEndpoint::toSockaddr(sockaddr_storage& out, bool forV6Socket) const noexcept {
    if (address.is4() && !forV6Socket) {
        auto* a = reinterpret_cast<sockaddr_in*>(&out);
        std::memset(a, 0, sizeof *a);
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        std::memcpy(&a->sin_addr, address.bytes, 4);
        return sizeof *a;
    }
    auto* a = reinterpret_cast<sockaddr_in6*>(&out);
    std::memset(a, 0, sizeof *a);
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    address.toMapped(reinterpret_cast<std::uint8_t*>(&a->sin6_addr));
    return sizeof *a;
}

std::string IpEndpoint::text() const {
    return (address.is6() ? "[" + address.text() + "]" : address.text()) + ":" + std::to_string(port);
}

} // namespace net
