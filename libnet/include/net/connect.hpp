// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Outgoing TCP connections on an IoLoop: an address from a literal or from the resolver, and a non-blocking connect
// with a timeout whose result comes on the loop thread. POSIX only for now. The socket a connect gives is the
// caller's: a TcpConnection over it, as a rule.
#pragma once

#if !defined(_WIN32)
#include <sys/socket.h>
#endif

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>

#include "net/io_loop.hpp"

namespace net {

/// The address of `host` when it needs no resolving: an IPv4 or IPv6 literal (IPv6 without brackets), or "localhost"
/// (127.0.0.1). False for a name.
bool numericAddress(const std::string& host, std::uint16_t port, sockaddr_storage& out, socklen_t& length);

/// getaddrinfo for `host`: blocking, so a caller runs it on a pool. The first IPv4 address when there is one (a server
/// that listens on 0.0.0.0 answers there), else the first. 0, or getaddrinfo's error (for gai_strerror).
int resolveAddress(const std::string& host, std::uint16_t port, sockaddr_storage& out, socklen_t& length);

/// The address of the unix domain socket at `path`; false when the path is empty or too long.
bool unixAddress(const std::string& path, sockaddr_storage& out, socklen_t& length);

/// One non-blocking connect. `done(fd, 0)` gives the connected socket (non-blocking, close-on-exec, TCP_NODELAY on);
/// `done(-1, error)` an errno value (ETIMEDOUT when `timeout` passed first). It runs once, on the loop thread, never
/// inside `start`. Destroying the object or `cancel` stops a connect in flight: its socket closes and `done` does
/// not run.
class TcpConnect
{
public:
    using Done = std::function<void(int fd, int error)>;
    explicit TcpConnect(IoLoop& loop);
    ~TcpConnect();
    TcpConnect(const TcpConnect&) = delete;
    TcpConnect& operator=(const TcpConnect&) = delete;

    void start(const sockaddr_storage& address, socklen_t length, std::chrono::milliseconds timeout, Done done);
    void cancel();
#if !defined(_WIN32)
    /// `hook` gets each socket before it connects, to set its options (SO_MARK, SO_BINDTODEVICE).
    void onSocket(std::function<void(int fd)> hook) { onSocket_ = std::move(hook); }
#endif

    struct State;

private:
    IoLoop& loop_;
#if !defined(_WIN32)
    std::function<void(int)> onSocket_;
#endif
    std::shared_ptr<State> state_;
};

}  // namespace net
