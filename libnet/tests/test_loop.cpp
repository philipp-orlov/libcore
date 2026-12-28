// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <future>
#include <memory>
#include <mutex>
#include <functional>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#include <sys/resource.h>
#endif

#include "mini_test.hpp"
#include "net/io_loop.hpp"
#include "sys/net.hpp"

// The client side of these tests is plain blocking sockets, spelled the same on both platforms.
#ifdef _WIN32
using ssize_t = int;
static const int SHUT_WR = SD_SEND;
static int sendAll(net::socket_t s, const char* data, size_t n) { return ::send(s, data, static_cast<int>(n), 0); }
static ssize_t receive(net::socket_t s, char* data, size_t n) { return ::recv(s, data, static_cast<int>(n), 0); }
#else
static int sendAll(net::socket_t s, const char* data, size_t n) { return static_cast<int>(::send(s, data, n, 0)); }
static ssize_t receive(net::socket_t s, char* data, size_t n) { return ::recv(s, data, n, 0); }
#endif
static const sys::Pal pal;

using namespace std::chrono_literals;

namespace {
uint16_t freePort() {
    net::socket_t s = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a);
    socklen_t len = sizeof a;
    ::getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
    sys::closeSocket(s);
    return ntohs(a.sin_port);
}
struct Loop {
    net::IoLoop loop;
    std::thread thread{[this] { loop.run(); }};
    ~Loop() { loop.stop(); thread.join(); }
};
}  // namespace

TEST(postAndTimersRunOnTheLoopThread) {
    Loop l;
    std::atomic<int> ran{0};
    std::thread::id loopThread;
    l.loop.post([&] { loopThread = std::this_thread::get_id(); ++ran; });
    const auto t0 = std::chrono::steady_clock::now();
    std::atomic<bool> fired{false};
    l.loop.addTimer(40ms, [&] { fired = true; });
    const auto cancelled = l.loop.addTimer(10ms, [&] { ran += 100; });
    l.loop.cancelTimer(cancelled);
    while (!fired && std::chrono::steady_clock::now() - t0 < 3s) std::this_thread::sleep_for(1ms);
    CHECK(fired);
    CHECK(std::chrono::steady_clock::now() - t0 >= 35ms);
    CHECK_EQ(ran.load(), 1);                         // the cancelled timer never ran
    CHECK(loopThread != std::this_thread::get_id());
}

TEST(taskQueueRejectsWhenFullButControlLaneStaysOpen) {
    net::IoLoop loop(2, 16);                          // never run: tasks just queue
    CHECK(loop.tryPost([] {}));
    CHECK(loop.tryPost([] {}));
    CHECK(!loop.tryPost([] {}));
    CHECK_EQ(loop.rejectedTasks(), 1u);
    loop.postControl([] {});                          // reserved slots
}

// Loop objects belong to their loop's thread: everything that touches a listener or a connection runs there.
template <class F>
static void onLoop(net::IoLoop& loop, F&& f) {
    std::promise<void> done;
    loop.post([&] { f(); done.set_value(); });
    done.get_future().wait();
}

TEST(echoServerOverTheLoop) {
    Loop l;
    const uint16_t port = freePort();
    std::atomic<int> accepted{0};
    std::vector<std::shared_ptr<net::TcpConnection>> connections;   // loop thread only
    std::unique_ptr<net::TcpListener> listener;
    auto echo = std::make_shared<std::function<void(std::shared_ptr<net::TcpConnection>)>>();
    *echo = [echo](std::shared_ptr<net::TcpConnection> c) {
        c->asyncRead(nullptr, 0, [echo, c](net::IoResult r) {
            if (!r.ok || r.bytes == 0) { c->close(); return; }
            auto copy = std::make_shared<std::vector<unsigned char>>(r.data, r.data + r.bytes);
            c->asyncWrite(copy->data(), copy->size(), [echo, c, copy](net::IoResult w) {
                if (w.ok) (*echo)(c); else c->close();
            });
        });
    };
    onLoop(l.loop, [&] {
        listener = std::make_unique<net::TcpListener>(l.loop, "127.0.0.1", port, false);
        listener->asyncAccept([&](net::socket_t fd) {
            auto c = std::make_shared<net::TcpConnection>(l.loop, fd);
            connections.push_back(c);
            ++accepted;
            (*echo)(c);
        });
    });

    for (int client = 0; client < 4; ++client) {
        net::socket_t s = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK_EQ(::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a), 0);
        for (int round = 0; round < 50; ++round) {
            char out[64], in[64];
            const int n = std::snprintf(out, sizeof out, "client %d round %d", client, round);
            CHECK_EQ(sendAll(s, out, static_cast<size_t>(n)), n);
            size_t got = 0;
            while (got < static_cast<size_t>(n)) {
                const ssize_t r = receive(s, in + got, sizeof in - got);
                if (r <= 0) break;
                got += static_cast<size_t>(r);
            }
            CHECK_EQ(got, static_cast<size_t>(n));
            CHECK(std::memcmp(in, out, got) == 0);
        }
        sys::closeSocket(s);
    }
    CHECK_EQ(accepted.load(), 4);
    onLoop(l.loop, [&] {
        listener->close();
        for (auto& c : connections) c->close();
        connections.clear();
        listener.reset();
        *echo = nullptr;   // break the callback's self reference
    });
}

// Data and the peer's FIN that arrive before the first read: a short read takes the data, and the read after it has to
// see the end, though epoll (edge-triggered) reported both in one event that has already been handled.
TEST(endOfStreamThatArrivedWithTheDataIsSeen) {
    Loop l;
    const uint16_t port = freePort();
    std::unique_ptr<net::TcpListener> listener;
    std::shared_ptr<net::TcpConnection> connection;   // loop thread only
    std::promise<void> acceptedPromise;
    onLoop(l.loop, [&] {
        listener = std::make_unique<net::TcpListener>(l.loop, "127.0.0.1", port, false);
        listener->asyncAccept([&](net::socket_t fd) {
            connection = std::make_shared<net::TcpConnection>(l.loop, fd);
            acceptedPromise.set_value();
        });
    });
    net::socket_t s = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK_EQ(::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a), 0);
    acceptedPromise.get_future().wait();
    CHECK_EQ(sendAll(s, "hello", 5), 5);
    ::shutdown(s, SHUT_WR);
    std::this_thread::sleep_for(100ms);  // both are in, and the loop has seen their event with no read waiting

    std::promise<size_t> first;
    std::promise<bool> second;
    onLoop(l.loop, [&] {
        connection->asyncRead(nullptr, 0, [&](net::IoResult r) {
            first.set_value(r.ok ? r.bytes : 0);
            connection->asyncRead(nullptr, 0, [&](net::IoResult end) { second.set_value(end.ok && end.bytes == 0); });
        });
    });
    auto firstResult = first.get_future();
    CHECK(firstResult.wait_for(2s) == std::future_status::ready);
    CHECK_EQ(firstResult.get(), size_t{5});
    auto secondResult = second.get_future();
    const bool ended = secondResult.wait_for(2s) == std::future_status::ready;
    CHECK(ended);
    if (ended)
        CHECK(secondResult.get());
    sys::closeSocket(s);
    onLoop(l.loop, [&] {
        if (connection)
            connection->close();
        connection.reset();
        listener->close();
        listener.reset();
    });
}

// A megabyte each way: the server reads into a buffer of its own (never the loop's), and answers with tryWrite first
// and asyncWrite for whatever the socket did not take at once. Every byte arrives, in order, on both sides.
TEST(largeTransferThroughCallerBuffersAndTryWrite) {
    Loop l;
    const uint16_t port = freePort();
    constexpr size_t kTotal = 1 << 20;
    std::unique_ptr<net::TcpListener> listener;
    std::shared_ptr<net::TcpConnection> connection;   // loop thread only
    std::vector<unsigned char> received(kTotal);
    std::vector<unsigned char> reply(kTotal);
    for (size_t i = 0; i < kTotal; ++i)
        reply[i] = static_cast<unsigned char>(i * 31 + 7);
    size_t got = 0;
    std::atomic<size_t> immediate{0};
    std::promise<bool> finished;
    std::function<void()> readOn = [&] {
        connection->asyncRead(received.data() + got, received.size() - got, [&](net::IoResult r) {
            if (!r.ok || r.bytes == 0) { finished.set_value(false); return; }
            CHECK(r.data == received.data() + got);   // in place: nothing was copied through another buffer
            got += r.bytes;
            if (got < kTotal) { readOn(); return; }
            const size_t sent = connection->tryWrite(reply.data(), 16, reply.data() + 16, reply.size() - 16);
            immediate = sent;
            connection->asyncWrite(reply.data() + sent, reply.size() - sent,
                                   [&](net::IoResult w) { finished.set_value(w.ok); });
        });
    };
    onLoop(l.loop, [&] {
        listener = std::make_unique<net::TcpListener>(l.loop, "127.0.0.1", port, false);
        listener->asyncAccept([&](net::socket_t fd) {
            connection = std::make_shared<net::TcpConnection>(l.loop, fd);
            readOn();
        });
    });
    net::socket_t s = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK_EQ(::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a), 0);
    std::vector<char> out(kTotal);
    for (size_t i = 0; i < kTotal; ++i)
        out[i] = static_cast<char>(i * 17 + 3);
    std::thread writer([&] {
        size_t at = 0;
        while (at < kTotal) {
            const int n = sendAll(s, out.data() + at, std::min<size_t>(kTotal - at, 64 * 1024));
            if (n <= 0) break;
            at += static_cast<size_t>(n);
        }
    });
    std::vector<char> in(kTotal);
    size_t read = 0;
    while (read < kTotal) {
        const ssize_t n = receive(s, in.data() + read, kTotal - read);
        if (n <= 0) break;
        read += static_cast<size_t>(n);
    }
    writer.join();
    auto done = finished.get_future();
    CHECK(done.wait_for(5s) == std::future_status::ready);
    CHECK_EQ(read, kTotal);
    CHECK(std::memcmp(in.data(), reply.data(), kTotal) == 0);
    CHECK(std::memcmp(received.data(), out.data(), kTotal) == 0);
    CHECK(immediate.load() >= 16u);   // an empty socket buffer takes at least the head at once
    sys::closeSocket(s);
    onLoop(l.loop, [&] {
        connection->close();
        connection.reset();
        listener->close();
        listener.reset();
    });
}

// Posting from the loop's own thread, and timers armed there, need no wakeup and still run: a chain of tasks each
// posting the next, ending in a timer.
TEST(tasksAndTimersQueuedFromTheLoopThreadRun) {
    Loop l;
    std::promise<int> done;
    std::atomic<int> hops{0};
    std::function<void()> hop = [&] {
        if (++hops < 1000) { l.loop.post(hop); return; }
        l.loop.addTimer(5ms, [&] { done.set_value(hops.load()); });
    };
    l.loop.post(hop);
    auto result = done.get_future();
    CHECK(result.wait_for(5s) == std::future_status::ready);
    CHECK_EQ(result.get(), 1000);
}

// Two loops that spin after work (setSpin) pass a task back and forth: none is lost while the other spins, sleeps or is
// between the two (a lost wakeup would hang here), and a spinning loop still sees its timers.
TEST(spinningLoopsTradeTasksWithNoneLost) {
    Loop a, b;
    a.loop.setSpin(50);
    b.loop.setSpin(5);
    std::promise<int> done;
    std::atomic<int> trips{0};
    std::function<void()> toA, toB;
    toB = [&] { b.loop.post(toA); };
    toA = [&] {
        const int n = ++trips;
        if (n == 10000) {
            a.loop.addTimer(2ms, [&] { done.set_value(trips.load()); });
            return;
        }
        // Now and then the other loop has gone to sleep first.
        if (n % 1000 == 0)
            std::this_thread::sleep_for(1ms);
        a.loop.post(toB);
    };
    a.loop.post(toB);
    auto result = done.get_future();
    CHECK(result.wait_for(20s) == std::future_status::ready);
    CHECK_EQ(result.get(), 10000);
}

#if !defined(_WIN32)
// The memory of a read is its caller's again when its callback ran, also when that is because the connection was closed: what
// arrived just before must not be written there by then.
TEST(aClosedConnectionWritesNoMore) {
    net::IoLoop loop;
    std::vector<unsigned char> buffer(4096);
    const char data[] = "late";
    int wrong = 0;
    for (int i = 0; i < 200; ++i) {
        int s[2];
        CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, s), 0);
        auto c = std::make_unique<net::TcpConnection>(loop, s[0]);
        bool ended = false;
        c->asyncRead(buffer.data(), buffer.size(), [&](net::IoResult r) { ended = !r.ok; });
        int rounds = 0;
        const auto turn = [&] {
            loop.post([&] { ++rounds; });
            const int until = rounds + 1;
            loop.runWhile([&] { return rounds < until; });
        };
        turn();
        CHECK_EQ(sendAll(s[1], data, sizeof data), int(sizeof data));
        c->close();
        CHECK(ended);
        std::fill(buffer.begin(), buffer.end(), static_cast<unsigned char>(0xAA));
        turn();
        turn();
        wrong += std::any_of(buffer.begin(), buffer.end(), [](unsigned char b) { return b != 0xAA; });
        ::close(s[1]);
    }
    CHECK_EQ(wrong, 0);
}

// Out of descriptors, a listener turns away who comes and does not keep the loop busy; later it accepts again.
TEST(aListenerWithoutDescriptorsWaits) {
    net::IoLoop loop;
    net::TcpListener listener(loop, "127.0.0.1", 0, false);
    std::vector<net::socket_t> accepted;
    const auto turnFor = [&](std::chrono::milliseconds time) {
        bool over = false;
        loop.addTimer(time, [&] { over = true; });
        const auto before = loop.iteration();
        loop.runWhile([&] { return !over; });
        return loop.iteration() - before;
    };
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons(listener.localPort());
    std::vector<int> clients;
    for (int i = 0; i < 6; ++i)
        clients.push_back(::socket(AF_INET, SOCK_STREAM, 0));
    rlimit was{};
    ::getrlimit(RLIMIT_NOFILE, &was);
    std::vector<int> others{::dup(clients[0])}; // the lowest that is free
    rlimit few = was;
    few.rlim_cur = static_cast<rlim_t>(others[0] + 4);
    CHECK_EQ(::setrlimit(RLIMIT_NOFILE, &few), 0);
    for (int fd; (fd = ::dup(clients[0])) >= 0;)
        others.push_back(fd);
    listener.asyncAccept([&](net::socket_t s) { accepted.push_back(s); });
    for (int i = 0; i < 5; ++i)
        CHECK_EQ(::connect(clients[size_t(i)], reinterpret_cast<sockaddr*>(&to), sizeof to), 0);
    const auto rounds = turnFor(500ms);
    for (const int fd : others)
        ::close(fd);
    CHECK(rounds < 200);
    CHECK_EQ(accepted.size(), std::size_t(0));
    int away = 0;
    for (int i = 0; i < 5; ++i) {
        char c;
        away += ::recv(clients[size_t(i)], &c, 1, MSG_DONTWAIT) == 0;
    }
    CHECK_EQ(away, 5);
    CHECK_EQ(::connect(clients[5], reinterpret_cast<sockaddr*>(&to), sizeof to), 0);
    turnFor(300ms);
    CHECK_EQ(accepted.size(), std::size_t(1));
    // Descriptors become free at any moment of it, also between an accept that failed and the round that hears of it: who
    // comes then is let in.
    for (int rounds = 1; rounds <= 4; ++rounds) {
        for (const auto s : accepted)
            ::close(s);
        accepted.clear();
        for (const std::size_t i : {std::size_t(4), std::size_t(5)}) {
            ::close(clients[i]);
            clients[i] = ::socket(AF_INET, SOCK_STREAM, 0);
        }
        others.clear();
        for (int fd; (fd = ::dup(clients[0])) >= 0;)
            others.push_back(fd);
        CHECK_EQ(::connect(clients[4], reinterpret_cast<sockaddr*>(&to), sizeof to), 0); // the accept fails for it
        for (int i = 0; i < rounds; ++i) {
            const auto before = loop.iteration();
            const auto timer = loop.addTimer(150ms, [] {});
            loop.runWhile([&] { return loop.iteration() == before; });
            loop.cancelTimer(timer);
        }
        for (const int fd : others)
            ::close(fd);
        CHECK_EQ(::connect(clients[5], reinterpret_cast<sockaddr*>(&to), sizeof to), 0);
        turnFor(300ms);
        char c;
        CHECK(!accepted.empty());
        CHECK(::recv(clients[5], &c, 1, MSG_DONTWAIT) < 0); // it is open: not turned away
    }
    ::setrlimit(RLIMIT_NOFILE, &was);
    for (const auto s : accepted)
        ::close(s);
    for (const int s : clients)
        ::close(s);
}

TEST(aWatchedDescriptorTellsAsLongAsItIsReady) {
    net::IoLoop loop;
    int s[2];
    CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, s), 0);
    auto w = std::make_unique<net::FdWatcher>(loop, s[0]);
    int calls = 0, stale = 0;
    std::uint32_t seen = 0;
    // Nothing is read: it comes again and again.
    w->start(net::FdWatcher::Readable, [&](std::uint32_t e) { ++calls, seen |= e; });
    CHECK_EQ(sendAll(s[1], "x", 1), 1);
    loop.runWhile([&] { return calls < 5; });
    CHECK_EQ(seen, std::uint32_t(net::FdWatcher::Readable));
    // Another callback and another event: the first is not heard of any more.
    calls = 0;
    seen = 0;
    int other = 0;
    w->start(net::FdWatcher::Writable, [&](std::uint32_t e) { ++other, seen |= e; });
    loop.runWhile([&] { return other < 5; });
    CHECK_EQ(calls, 0);
    CHECK_EQ(seen, std::uint32_t(net::FdWatcher::Writable));
    // Stopped, it is silent; started again from its own callback it goes on.
    w->stop();
    bool late = false;
    loop.addTimer(20ms, [&] { late = true; });
    other = 0;
    loop.runWhile([&] { return !late; });
    CHECK_EQ(other, 0);
    w->start(net::FdWatcher::Readable, [&](std::uint32_t) {
        ++stale;
        w->start(net::FdWatcher::Readable | net::FdWatcher::Writable, [&](std::uint32_t e) { ++other, seen |= e; });
    });
    loop.runWhile([&] { return other < 3; });
    CHECK_EQ(stale, 1);
    CHECK((seen & net::FdWatcher::Readable) != 0);
    // The other end goes; the callback destroys its watcher.
    seen = 0;
    w->start(net::FdWatcher::Readable, [&](std::uint32_t e) {
        seen |= e;
        if (e & net::FdWatcher::Hangup)
            w.reset();
    });
    ::close(s[1]);
    loop.runWhile([&] { return w != nullptr; });
    CHECK((seen & net::FdWatcher::Hangup) != 0);
    ::close(s[0]);
}
#endif

#ifdef __linux__
// A loop that ends while a timer or a task that never ran is all that holds a connection: that closes then, with the loop
// still whole, and what waits on it learns so. (Only a sanitizer sees the difference when it goes wrong.)
TEST(aLoopThatEndsLetsGoOfConnections) {
    struct Holder {
        std::shared_ptr<net::TcpConnection> connection;
        std::function<void()> atEnd;
        ~Holder() { atEnd(); }
    };
    int ended = 0, told = 0;
    {
        auto loop = std::make_unique<net::IoLoop>();
        std::vector<int> others;
        for (int way = 0; way < 3; ++way) {
            int fds[2];
            CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds) == 0);
            others.push_back(fds[1]);
            auto holder = std::make_shared<Holder>();
            holder->connection = std::make_shared<net::TcpConnection>(*loop, fds[0]);
            const std::uint64_t other = loop->addTimer(1h, [] {});
            holder->atEnd = [&ended, l = loop.get(), other] {
                ++ended;
                l->cancelTimer(other); // the owner tidies up as usual
            };
            holder->connection->asyncRead(nullptr, 0, [&told](net::IoResult r) { told += !r.ok; });
            if (way == 0)
                loop->addTimer(1h, [holder] {});
            else if (way == 1)
                loop->post([holder] {});
            else
                loop->postControl([holder] {});
        }
        loop.reset();
        CHECK_EQ(ended, 3);
        CHECK_EQ(told, 3);
        for (const int fd : others)
            ::close(fd);
    }
}
#endif

int main() { return tst::runAll("net_loop"); }
