// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Addresses, the batched UDP socket over loopback, and the TUN device: its part needs root and skips without it.

#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include "mini_test.hpp"
#include "net/address.hpp"
#include "net/netlink.hpp"
#include "net/tun.hpp"
#include "net/udp_batch.hpp"

using namespace net;

TEST(addresses) {
    IpAddress a;
    CHECK(IpAddress::parse("100.64.0.1", a) && a.is4() && a.text() == "100.64.0.1");
    CHECK(IpAddress::parse("fd7a:115c:a1e0::1", a) && a.is6() && a.text() == "fd7a:115c:a1e0::1");
    CHECK(!IpAddress::parse("example.com", a) && !IpAddress::parse("1.2.3", a) && !IpAddress::parse("", a));
    IpPrefix p;
    CHECK(IpPrefix::parse("10.1.2.3/9", p) && p.masked().text() == "10.0.0.0/9");
    CHECK(p.contains(IpAddress::v4(10, 127, 0, 1)) && !p.contains(IpAddress::v4(10, 128, 0, 1)));
    CHECK(IpPrefix::parse("::/0", p) && p.contains(a) && !p.contains(IpAddress::v4(1, 2, 3, 4)));
    CHECK(!IpPrefix::parse("10.0.0.0/33", p) && !IpPrefix::parse("10.0.0.0/", p) && !IpPrefix::parse("10.0.0.0/-1", p));
    IpEndpoint e;
    CHECK(IpEndpoint::parse("[::1]:80", e) && e.text() == "[::1]:80" && e.port == 80);
    CHECK(IpEndpoint::parse("1.2.3.4:65535", e) && !IpEndpoint::parse("1.2.3.4:65536", e) && !IpEndpoint::parse("::1:80", e));
    sockaddr_storage s;
    IpEndpoint::parse("1.2.3.4:5", e);
    e.toSockaddr(s, true);
    CHECK(s.ss_family == AF_INET6 && IpEndpoint::from(reinterpret_cast<sockaddr*>(&s)) == e);
}

TEST(udpBatch) {
    for (const bool offload : {true, false}) {
        UdpBatchSocket::Options options;
        options.offload = offload;
        UdpBatchSocket a, b;
        CHECK_EQ(a.open(options), 0);
        CHECK_EQ(b.open(options), 0);
        const IpEndpoint to{IpAddress::v4(127, 0, 0, 1), b.localPort()};
        // Sizes that join, that end a joined send, and that start another; and more than one flush's worth.
        std::vector<std::string> sent;
        for (int i = 0; i < 500; ++i) {
            const std::size_t size = i % 70 == 69 ? 100 : i % 11 == 10 ? 1400 : 1300;
            sent.push_back(tst::blob(size, std::uint64_t(i)));
        }
        std::vector<std::string> got;
        auto collect = [](void* context, std::uint8_t* data, std::size_t size, const IpEndpoint&) {
            static_cast<std::vector<std::string>*>(context)->emplace_back(reinterpret_cast<char*>(data), size);
        };
        for (std::size_t i = 0; i < sent.size(); ++i) {
            CHECK(a.send(sent[i].data(), sent[i].size(), to));
            if (i % 100 == 99) {
                a.flush();
                while (b.receive(collect, &got)) {
                }
            }
        }
        CHECK(got == sent);
        CHECK_EQ(b.stats().datagramsIn, std::uint64_t(500));
        if (offload)
            CHECK(a.stats().callsOut < 50);
    }
}

namespace {

/// Everything that enters the device goes out of it again with the two addresses exchanged, as from the other side.
void reflect(Tun& tun, const std::atomic<bool>& stop) {
    std::vector<std::vector<std::uint8_t>> batch;
    while (!stop) {
        pollfd p{tun.fd(), POLLIN, 0};
        if (::poll(&p, 1, 20) <= 0)
            continue;
        batch.clear();
        for (int i = 0; i < 16; ++i)
            if (!tun.read(
                    [](void* context, std::uint8_t* packet, std::size_t size) {
                        static_cast<std::vector<std::vector<std::uint8_t>>*>(context)->emplace_back(packet, packet + size);
                    },
                    &batch))
                break;
        for (auto& packet : batch) {
            if (packet[0] >> 4 == 4)
                std::swap_ranges(&packet[12], &packet[16], &packet[16]);
            else
                std::swap_ranges(&packet[8], &packet[24], &packet[24]);
            tun.write(packet.data(), packet.size());
        }
        tun.flush();
    }
}

} // namespace

TEST(tunStreams) {
    Tun tun;
    Tun::Options options;
    options.name = "coretest%d";
    if (const int error = tun.open(options)) {
        std::printf("no TUN device (%s): skipped\n", std::strerror(error));
        return;
    }
    Netlink netlink;
    const int index = int(::if_nametoindex(tun.name().c_str()));
    // A connection from 198.18.7.1 to 198.18.7.2 comes back as one from .2 to .1: this process is both ends, and every byte
    // of it crosses the device twice.
    IpPrefix mine4, mine6;
    IpPrefix::parse("198.18.7.1/24", mine4);
    IpPrefix::parse("fd00:7e57::1/64", mine6);
    CHECK_EQ(netlink.linkUp(index, 1280), 0);
    CHECK_EQ(netlink.addAddress(index, mine4), 0);
    netlink.addAddress(index, mine6);
    bool found = false;
    for (const Interface& i : listInterfaces())
        found = found || (i.index == index && !i.addresses.empty());
    CHECK(found);
    std::atomic<bool> stop{false};
    std::thread reflector([&] { reflect(tun, stop); });
    for (const char* other : {"198.18.7.2", "fd00:7e57::2"}) {
        IpEndpoint to;
        IpAddress::parse(other, to.address);
        const int domain = to.address.is4() ? AF_INET : AF_INET6;
        const int listener = ::socket(domain, SOCK_STREAM, 0);
        if (listener < 0) {
            std::printf("no IPv%d here: its half skipped\n", int(to.address.family));
            continue;
        }
        sockaddr_storage address;
        IpEndpoint any;
        any.address.family = to.address.family;
        socklen_t length = any.toSockaddr(address);
        CHECK(::bind(listener, reinterpret_cast<sockaddr*>(&address), length) == 0 && ::listen(listener, 1) == 0);
        length = sizeof address;
        ::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length);
        to.port = IpEndpoint::from(reinterpret_cast<sockaddr*>(&address)).port;
        const std::string sent = tst::blob(8 << 20, 42);
        std::string got;
        std::thread server([&] {
            const int c = ::accept(listener, nullptr, nullptr);
            char buffer[65536];
            for (ssize_t n; (n = ::read(c, buffer, sizeof buffer)) > 0;)
                got.append(buffer, std::size_t(n));
            ::close(c);
        });
        const int client = ::socket(domain, SOCK_STREAM, 0);
        length = to.toSockaddr(address);
        CHECK_EQ(::connect(client, reinterpret_cast<sockaddr*>(&address), length), 0);
        for (std::size_t at = 0; at < sent.size();) {
            const ssize_t n = ::write(client, sent.data() + at, sent.size() - at);
            if (n <= 0)
                break;
            at += std::size_t(n);
        }
        ::close(client);
        server.join();
        ::close(listener);
        CHECK(got == sent);
    }
    stop = true;
    reflector.join();
    CHECK(tun.stats().packetsIn > 2 * tun.stats().callsOut);
    CHECK_EQ(tun.stats().dropped, std::uint64_t(0));
    std::printf("tun: %llu packets in %llu reads, out in %llu writes\n", (unsigned long long)tun.stats().packetsIn,
                (unsigned long long)tun.stats().callsIn, (unsigned long long)tun.stats().callsOut);
}

TEST(policyRules) {
    Netlink netlink;
    Netlink::Rule rule;
    rule.priority = 31999;
    rule.table = 7777;
    rule.mark = rule.markMask = 0x80000;
    if (netlink.addRule(rule) != 0) {
        std::printf("no permission for rules: skipped\n");
        return;
    }
    CHECK_EQ(netlink.addRule(rule), EEXIST);
    CHECK_EQ(netlink.removeRule(rule), 0);
    CHECK_EQ(netlink.removeRule(rule), ENOENT);
}

int main() { return tst::runAll("net_batch"); }
