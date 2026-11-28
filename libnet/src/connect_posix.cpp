// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/connect.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstddef>

#include <cerrno>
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

struct TcpConnect::State
{
    IoLoop* loop = nullptr;
    int fd = -1;
    std::unique_ptr<FdWatcher> watch;
    std::uint64_t timer = 0;
    Done done;
    bool finished = false;

    /// Once: stop watching, and hand over the socket or the error.
    void finish(int error)
    {
        if (finished)
            return;
        finished = true;
        if (watch)
            watch->stop();
        if (timer)
            loop->cancelTimer(timer);
        timer = 0;
        const int out = error ? -1 : fd;
        if (error && fd >= 0)
            ::close(fd);
        fd = -1;
        Done d = std::move(done);
        if (d)
            d(out, error);
    }
};

TcpConnect::TcpConnect(IoLoop& loop) : loop_(loop) {}

TcpConnect::~TcpConnect() { cancel(); }

void TcpConnect::cancel()
{
    if (!state_)
        return;
    std::shared_ptr<State> s = std::move(state_);
    if (!s->finished) {
        s->finished = true;
        s->done = nullptr;
        if (s->watch)
            s->watch->stop();
        if (s->timer)
            loop_.cancelTimer(s->timer);
        if (s->fd >= 0)
            ::close(s->fd);
        s->fd = -1;
    }
}

void TcpConnect::start(const sockaddr_storage& address, socklen_t length, std::chrono::milliseconds timeout, Done done)
{
    cancel();
    auto s = std::make_shared<State>();
    s->loop = &loop_;
    s->done = std::move(done);
    state_ = s;
    std::weak_ptr<State> weak = s;
    auto later = [this, weak](int error) {
        // An answer known at once still comes on a later turn of the loop.
        loop_.post([weak, error] {
            if (auto st = weak.lock())
                st->finish(error);
        });
    };
    s->fd = ::socket(address.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s->fd < 0) {
        later(errno);
        return;
    }
    int one = 1;
    ::setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (::connect(s->fd, reinterpret_cast<const sockaddr*>(&address), length) == 0) {
        later(0);
        return;
    }
    if (errno != EINPROGRESS) {
        later(errno);
        return;
    }
    s->watch = std::make_unique<FdWatcher>(loop_, s->fd);
    s->watch->start(FdWatcher::Writable, [weak](std::uint32_t) {
        auto st = weak.lock();
        if (!st || st->finished)
            return;
        int err = 0;
        socklen_t len = sizeof err;
        ::getsockopt(st->fd, SOL_SOCKET, SO_ERROR, &err, &len);
        st->finish(err);
    });
    if (timeout.count() > 0) {
        try {
            s->timer = loop_.addTimer(timeout, [weak] {
                if (auto st = weak.lock()) {
                    st->timer = 0;
                    st->finish(ETIMEDOUT);
                }
            });
        } catch (const std::exception&) {
            // No timer free: the system's own connect timeout applies.
        }
    }
}

}  // namespace net
