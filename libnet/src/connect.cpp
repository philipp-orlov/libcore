// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The addresses TcpConnect takes, on every system (the connect itself is in connect_posix.cpp and connect_windows.cpp).
#include "net/connect.hpp"

#if defined(_WIN32)
#include <afunix.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/un.h>
#endif

#include <cstddef>
#include <cstring>

namespace net {

bool numericAddress(const std::string& host, std::uint16_t port, sockaddr_storage& out, socklen_t& length)
{
    out = sockaddr_storage{};
    auto* v4 = reinterpret_cast<sockaddr_in*>(&out);
    if (::inet_pton(AF_INET, host.c_str(), &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        length = sizeof(sockaddr_in);
        return true;
    }
    auto* v6 = reinterpret_cast<sockaddr_in6*>(&out);
    if (::inet_pton(AF_INET6, host.c_str(), &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        length = sizeof(sockaddr_in6);
        return true;
    }
    if (host == "localhost") {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        length = sizeof(sockaddr_in);
        return true;
    }
    return false;
}

int resolveAddress(const std::string& host, std::uint16_t port, sockaddr_storage& out, socklen_t& length)
{
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    const int rc = ::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &result);
    if (rc != 0)
        return rc;
    const addrinfo* pick = result;
    for (const addrinfo* a = result; a; a = a->ai_next)
        if (a->ai_family == AF_INET) {
            pick = a;
            break;
        }
    out = sockaddr_storage{};
    std::memcpy(&out, pick->ai_addr, pick->ai_addrlen);
    length = socklen_t(pick->ai_addrlen);
    ::freeaddrinfo(result);
    return 0;
}

bool unixAddress(const std::string& path, sockaddr_storage& out, socklen_t& length)
{
    out = sockaddr_storage{};
    auto* a = reinterpret_cast<sockaddr_un*>(&out);
    if (path.empty() || path.size() >= sizeof(a->sun_path))
        return false;
    a->sun_family = AF_UNIX;
    std::memcpy(a->sun_path, path.data(), path.size());
    length = socklen_t(offsetof(sockaddr_un, sun_path) + path.size() + 1);
    return true;
}

}  // namespace net
