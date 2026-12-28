// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// net::TcpConnect and the address helpers: a connect to a listener on the same loop, bytes both ways over the
// connection it gives, a refused port, a cancel, literals and localhost, a name through the resolver.
#if defined(_WIN32)
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#include <cerrno>
#include <string>

#include "mini_test.hpp"
#include "net/connect.hpp"

TEST(connectsToAListenerAndCarriesBytes)
{
    net::IoLoop loop;
    net::TcpListener listener(loop, "127.0.0.1", 0, false);
    std::shared_ptr<net::TcpConnection> served;
    std::string got;
    listener.asyncAccept([&](net::socket_t fd) {
        served = std::make_shared<net::TcpConnection>(loop, fd);
        served->asyncRead(nullptr, 0, [&](net::IoResult r) {
            got.assign(reinterpret_cast<const char*>(r.data), r.bytes);
            served->asyncWrite(reinterpret_cast<const unsigned char*>("pong"), 4, [](net::IoResult) {});
        });
    });
    sockaddr_storage address;
    socklen_t length = 0;
    CHECK(net::numericAddress("127.0.0.1", listener.localPort(), address, length));
    net::TcpConnect connect(loop);
    int fd = -2, error = -1;
    connect.start(address, length, std::chrono::milliseconds(5000), [&](int f, int e) {
        fd = f;
        error = e;
    });
    CHECK_EQ(fd, -2);  // never inside start
    loop.runWhile([&] { return fd == -2; });
    CHECK_EQ(error, 0);
    CHECK(fd >= 0);
    auto client = std::make_shared<net::TcpConnection>(loop, fd);
    std::string reply;
    client->asyncWrite(reinterpret_cast<const unsigned char*>("ping"), 4, [&](net::IoResult) {
        client->asyncRead(nullptr, 0, [&](net::IoResult r) { reply.assign(reinterpret_cast<const char*>(r.data), r.bytes); });
    });
    loop.runWhile([&] { return reply.empty(); });
    CHECK_EQ(got, std::string("ping"));
    CHECK_EQ(reply, std::string("pong"));
}

TEST(refusedAndCanceled)
{
    net::IoLoop loop;
    int port = 0;
    {
        net::TcpListener closed(loop, "127.0.0.1", 0, false);
        port = closed.localPort();
    }
    sockaddr_storage address;
    socklen_t length = 0;
    CHECK(net::numericAddress("localhost", std::uint16_t(port), address, length));
    net::TcpConnect refused(loop);
    int fd = -2, error = 0;
    refused.start(address, length, std::chrono::milliseconds(5000), [&](int f, int e) {
        fd = f;
        error = e;
    });
    loop.runWhile([&] { return fd == -2; });
    CHECK_EQ(fd, -1);
    CHECK_EQ(error, ECONNREFUSED);

    bool called = false;
    {
        net::TcpConnect dropped(loop);
        dropped.start(address, length, std::chrono::milliseconds(5000), [&](int, int) { called = true; });
    }
    // A while for anything posted to run: nothing is.
    bool waited = false;
    loop.addTimer(std::chrono::milliseconds(50), [&] { waited = true; });
    loop.runWhile([&] { return !waited; });
    CHECK(!called);
}

TEST(addresses)
{
    sockaddr_storage address;
    socklen_t length = 0;
    CHECK(net::numericAddress("::1", 80, address, length));
    CHECK_EQ(int(address.ss_family), AF_INET6);
    CHECK(!net::numericAddress("example.invalid", 80, address, length));
    CHECK_EQ(net::resolveAddress("localhost", 80, address, length), 0);
    CHECK(length > 0);
    CHECK(net::resolveAddress("no-such-host.invalid", 80, address, length) != 0);
}

#if !defined(NET_READS_STAY) // the io_uring loop: a read given to the kernel completes
TEST(aPendingReadIsWithdrawn)
{
    net::IoLoop loop;
    net::TcpListener listener(loop, "127.0.0.1", 0, false);
    std::shared_ptr<net::TcpConnection> served;
    listener.asyncAccept([&](net::socket_t fd) { served = std::make_shared<net::TcpConnection>(loop, fd); });
    sockaddr_storage address;
    socklen_t length = 0;
    net::numericAddress("127.0.0.1", listener.localPort(), address, length);
    net::TcpConnect connect(loop);
    int fd = -2;
    connect.start(address, length, std::chrono::milliseconds(5000), [&](int f, int) { fd = f; });
    loop.runWhile([&] { return fd == -2 || !served; });
    auto client = std::make_shared<net::TcpConnection>(loop, fd);
    bool first = false;
    CHECK(!client->cancelRead());
    client->asyncRead(nullptr, 0, [&](net::IoResult) { first = true; });
    CHECK(client->cancelRead());
    // A new reader gets the bytes; the withdrawn one never runs.
    std::string got;
    client->asyncRead(nullptr, 0, [&](net::IoResult r) { got.assign(reinterpret_cast<const char*>(r.data), r.bytes); });
    served->asyncWrite(reinterpret_cast<const unsigned char*>("abc"), 3, [](net::IoResult) {});
    loop.runWhile([&] { return got.empty(); });
    CHECK_EQ(got, std::string("abc"));
    CHECK(!first);
}
#endif

#if !defined(_WIN32)  // the loop has no Unix domain sockets on Windows
TEST(unixDomainSockets)
{
    net::IoLoop loop;
    const std::string path = "/tmp/libnet-test-" + std::to_string(::getpid()) + ".sock";
    ::unlink(path.c_str());
    net::TcpListener listener(loop, path, 0, false);
    std::shared_ptr<net::TcpConnection> served;
    listener.asyncAccept([&](net::socket_t fd) {
        served = std::make_shared<net::TcpConnection>(loop, fd);
        served->asyncWrite(reinterpret_cast<const unsigned char*>("over unix"), 9, [](net::IoResult) {});
    });
    sockaddr_storage address;
    socklen_t length = 0;
    CHECK(net::unixAddress(path, address, length));
    net::TcpConnect connect(loop);
    int fd = -2;
    connect.start(address, length, std::chrono::milliseconds(5000), [&](int f, int) { fd = f; });
    loop.runWhile([&] { return fd == -2; });
    CHECK(fd >= 0);
    auto client = std::make_shared<net::TcpConnection>(loop, fd);
    std::string got;
    client->asyncRead(nullptr, 0, [&](net::IoResult r) { got.assign(reinterpret_cast<const char*>(r.data), r.bytes); });
    loop.runWhile([&] { return got.empty(); });
    CHECK_EQ(got, std::string("over unix"));
    ::unlink(path.c_str());
}
#endif

int main() { return tst::runAll("connect"); }
