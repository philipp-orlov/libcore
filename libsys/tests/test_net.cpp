// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif

#include "mini_test.hpp"
#include "sys/net.hpp"

TEST(listenAddressForms) {
    sys::ListenAddress a;
    CHECK(sys::resolveListenAddress("", 8080, a));
    CHECK_EQ(a.family, AF_INET);
    CHECK(!a.dualStack);
    CHECK(sys::resolveListenAddress("::", 8080, a));
    CHECK_EQ(a.family, AF_INET6);
    CHECK(a.dualStack);
    CHECK(sys::resolveListenAddress("[127.0.0.1]", 9, a));
    CHECK_EQ(a.family, AF_INET);
    CHECK(sys::resolveListenAddress("::1", 9, a));
    CHECK_EQ(a.family, AF_INET6);
    CHECK(!a.dualStack);
    CHECK(!sys::resolveListenAddress("definitely.not.a.host.invalid", 9, a));
}

TEST(socketOptions) {
    sys::Pal pal;
    const sys::socket_t s = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s != sys::kInvalidSocket);
    CHECK(sys::setNonBlocking(s));
    CHECK(sys::setTcpNoDelay(s));
    CHECK(sys::setReuseAddr(s));
    CHECK(sys::setReusePort(s));
    sys::closeSocket(s);
#if defined(_WIN32)
    CHECK(sys::wouldBlock(WSAEWOULDBLOCK));
    CHECK(!sys::wouldBlock(WSAECONNRESET));
#else
    CHECK(sys::wouldBlock(EAGAIN));
    CHECK(!sys::wouldBlock(ECONNRESET));
#endif
    CHECK(!sys::setNonBlocking(-1));
}

TEST(aMappedAddressBecomesV4)
{
    sockaddr_storage a{};
    auto* v6 = reinterpret_cast<sockaddr_in6*>(&a);
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons(80);
    CHECK_EQ(inet_pton(AF_INET6, "::ffff:192.0.2.7", &v6->sin6_addr), 1);
    socklen_t length = sizeof(sockaddr_in6);
    sys::unmapV4(a, length);
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&a);
    CHECK_EQ(int(a.ss_family), AF_INET);
    CHECK_EQ(length, socklen_t(sizeof(sockaddr_in)));
    CHECK_EQ(ntohs(v4->sin_port), 80);
    CHECK_EQ(ntohl(v4->sin_addr.s_addr), 0xc0000207u);
    a = {};
    v6->sin6_family = AF_INET6;
    v6->sin6_addr = in6addr_loopback;
    length = sizeof(sockaddr_in6);
    sys::unmapV4(a, length);
    CHECK_EQ(int(a.ss_family), AF_INET6);
}

int main() { return tst::runAll("net"); }
