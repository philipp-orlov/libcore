// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// What a loop that ends leaves behind: nothing. A listener, a connection that reads and one whose write waits are closed,
// and the loop goes at once, before it could see their operations end (on Windows each of those holds its owner until
// its completion is taken).

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <new>
#include <vector>

#include "mini_test.hpp"
#include "net/connect.hpp"

namespace {
std::atomic<long> blocks{0};
void* take(std::size_t size) {
    void* p = std::malloc(size ? size : 1);
    if (!p)
        throw std::bad_alloc();
    ++blocks;
    return p;
}
void give(void* p) noexcept {
    if (!p)
        return;
    --blocks;
    std::free(p);
}
} // namespace

void* operator new(std::size_t size) { return take(size); }
void* operator new[](std::size_t size) { return take(size); }
void operator delete(void* p) noexcept { give(p); }
void operator delete[](void* p) noexcept { give(p); }
void operator delete(void* p, std::size_t) noexcept { give(p); }
void operator delete[](void* p, std::size_t) noexcept { give(p); }

namespace {
void round(const std::vector<unsigned char>& message) {
    auto loop = std::make_unique<net::IoLoop>();
    auto listener = std::make_unique<net::TcpListener>(*loop, "127.0.0.1", std::uint16_t(0), false);
    std::shared_ptr<net::TcpConnection> served, client;
    listener->asyncAccept([&](net::socket_t fd) { served = std::make_shared<net::TcpConnection>(*loop, fd); });
    sockaddr_storage address;
    socklen_t length = 0;
    CHECK(net::numericAddress("127.0.0.1", listener->localPort(), address, length));
    auto connect = std::make_unique<net::TcpConnect>(*loop);
    connect->start(address, length, std::chrono::milliseconds(5000), [&](int fd, int) {
        CHECK(fd >= 0);
        client = std::make_shared<net::TcpConnection>(*loop, fd);
    });
    loop->runWhile([&] { return !served || !client; });

    int told = 0;
    served->asyncWrite(message.data(), message.size(), [&](net::IoResult r) { told += !r.ok; }); // nobody reads it
    served->asyncRead(nullptr, 0, [&](net::IoResult r) { told += !r.ok; });
    connect.reset();
    listener.reset();
    client.reset();
    served.reset();
    CHECK_EQ(told, 2);
    loop.reset();
}

long handles() {
#if defined(_WIN32)
    DWORD count = 0;
    ::GetProcessHandleCount(::GetCurrentProcess(), &count);
    return static_cast<long>(count);
#else
    return 0;
#endif
}
} // namespace

TEST(aLoopThatEndsLeavesNothing) {
    const std::vector<unsigned char> message(64 * 1024 * 1024);
    round(message); // what is made one time
    const long blocksBefore = blocks, handlesBefore = handles();
    for (int i = 0; i < 40; ++i)
        round(message);
    CHECK_EQ(blocks.load(), blocksBefore);
    CHECK(handles() - handlesBefore < 20); // (the system has some of its own come and go)
}

int main() { return tst::runAll("net_loop_end"); }
