// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/connect.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace net {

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
        done = nullptr;  // (a std::function of libc++ can keep its target after a move)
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
#if defined(__APPLE__)
    // (macOS has no SOCK_NONBLOCK and no SOCK_CLOEXEC.)
    s->fd = ::socket(address.ss_family, SOCK_STREAM, 0);
#else
    s->fd = ::socket(address.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#endif
    if (s->fd < 0) {
        later(errno);
        return;
    }
#if defined(__APPLE__)
    sys::setNonBlocking(s->fd);
    ::fcntl(s->fd, F_SETFD, FD_CLOEXEC);
#endif
    if (onSocket_)
        onSocket_(s->fd);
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
