// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// net::UdpSocket: datagrams both ways between two sockets on one loop, a connected socket, addresses, options.
#include <cerrno>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

#include "mini_test.hpp"
#include "net/udp.hpp"

TEST(datagramsBothWaysWithTheirSenders)
{
    net::IoLoop loop;
    net::UdpSocket a(loop, 4), b(loop, 4);
    CHECK_EQ(a.bind("127.0.0.1", 0), 0);
    CHECK_EQ(b.bind("127.0.0.1", 0), 0);
    std::string aAddr, bAddr;
    std::uint16_t aPort = 0, bPort = 0;
    CHECK(a.localAddress(aAddr, aPort));
    CHECK(b.localAddress(bAddr, bPort));
    CHECK_EQ(aAddr, std::string("127.0.0.1"));
    std::vector<std::string> gotA, gotB;
    std::uint16_t from = 0;
    a.start([&](const unsigned char* d, std::size_t n, const std::string&, std::uint16_t port, int family) {
        gotA.emplace_back(reinterpret_cast<const char*>(d), n);
        from = port;
        CHECK_EQ(family, 4);
    });
    b.start([&](const unsigned char* d, std::size_t n, const std::string&, std::uint16_t, int) {
        gotB.emplace_back(reinterpret_cast<const char*>(d), n);
    });
    CHECK_EQ(b.sendTo("ping", 4, "127.0.0.1", aPort), 0);
    CHECK_EQ(b.sendTo("", 0, "127.0.0.1", aPort), 0);  // an empty datagram is one too
    loop.runWhile([&] { return gotA.size() < 2; });
    CHECK_EQ(gotA[0], std::string("ping"));
    CHECK_EQ(gotA[1], std::string());
    CHECK_EQ(from, bPort);
    CHECK_EQ(a.connect("127.0.0.1", bPort), 0);
    CHECK_EQ(a.send("pong", 4), 0);
    loop.runWhile([&] { return gotB.empty(); });
    CHECK_EQ(gotB[0], std::string("pong"));
    std::string peer;
    std::uint16_t peerPort = 0;
    CHECK(a.remoteAddress(peer, peerPort));
    CHECK_EQ(peerPort, bPort);
    CHECK_EQ(a.disconnect(), 0);
    CHECK(!a.remoteAddress(peer, peerPort));
}

TEST(optionsAndErrors)
{
    net::IoLoop loop;
    net::UdpSocket s(loop, 4, true);
    CHECK_EQ(s.setBroadcast(true), 0);
    CHECK_EQ(s.setTtl(32), 0);
    CHECK_EQ(s.setMulticastTtl(4), 0);
    CHECK_EQ(s.setMulticastLoopback(true), 0);
    CHECK_EQ(s.setReceiveBufferSize(1 << 16), 0);
    CHECK(s.receiveBufferSize() >= 1 << 16);
    CHECK_EQ(s.bind("not an address", 0), EINVAL);
    CHECK_EQ(s.sendTo("x", 1, "nor this", 9), EINVAL);
    net::UdpSocket six(loop, 6);
    const int bound = six.bind("::1", 0);
    if (six.fd() < 0 || bound == EADDRNOTAVAIL) {
        std::puts("skipped: this machine has no IPv6");
        return;
    }
    CHECK_EQ(bound, 0);
    std::string addr;
    std::uint16_t port = 0;
    CHECK(six.localAddress(addr, port));
    CHECK_EQ(addr, std::string("::1"));
}

int main() { return tst::runAll("udp"); }

TEST(aHandlerMayDestroyItsSocket)
{
    // Two datagrams wait; the handler of the first one destroys the socket. The read loop of that wake-up ends there
    // (it read the socket's descriptor again before: memory that was freed).
    net::IoLoop loop;
    auto a = std::make_unique<net::UdpSocket>(loop, 4);
    net::UdpSocket b(loop, 4);
    CHECK_EQ(a->bind("127.0.0.1", 0), 0);
    std::string address;
    std::uint16_t port = 0;
    CHECK(a->localAddress(address, port));
    int got = 0;
    a->start([&](const unsigned char*, std::size_t, const std::string&, std::uint16_t, int) {
        ++got;
        a.reset();
    });
    CHECK_EQ(b.sendTo("one", 3, "127.0.0.1", port), 0);
    CHECK_EQ(b.sendTo("two", 3, "127.0.0.1", port), 0);
    loop.runWhile([&] { return got == 0; });
    CHECK_EQ(got, 1);
    CHECK(!a);
}
