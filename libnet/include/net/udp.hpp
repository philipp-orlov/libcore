// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// UDP sockets on an IoLoop: bind, send to an address (or to the connected peer), and datagrams as they arrive with
// their sender, on the loop thread. Broadcast, TTL, multicast membership and loopback. POSIX only for now.
#pragma once

#if !defined(_WIN32)
#include <sys/socket.h>
#endif

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "net/io_loop.hpp"

namespace net {

class UdpSocket
{
public:
    /// One datagram: its bytes (valid during the call), the sender's address as text and port, and its family (4 or 6).
    using OnMessage = std::function<void(const unsigned char* data, std::size_t size, const std::string& address,
                                         std::uint16_t port, int family)>;

    /// A socket of `family` (4 or 6); `reuseAddress` sets SO_REUSEADDR (and SO_REUSEPORT). `ipv6Only` for family 6.
    UdpSocket(IoLoop& loop, int family, bool reuseAddress = false, bool ipv6Only = false);
    ~UdpSocket();
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    /// 0, or an errno value. An empty address is every interface.
    int bind(const std::string& address, std::uint16_t port);
    /// Sets the default peer: `send` without an address goes there, and only its datagrams arrive. 0 or errno.
    int connect(const std::string& address, std::uint16_t port);
    int disconnect();
    /// One datagram; 0, or an errno value (EAGAIN when the socket's buffer is full: the datagram is dropped).
    int sendTo(const void* data, std::size_t size, const std::string& address, std::uint16_t port);
    int send(const void* data, std::size_t size);
    /// Datagrams from now on go to `onMessage`; `start` again to change it, `stop` to pause.
    void start(OnMessage onMessage);
    void stop();
    void close();

    int setBroadcast(bool on);
    int setTtl(int ttl);
    int setMulticastTtl(int ttl);
    int setMulticastLoopback(bool on);
    int setMulticastInterface(const std::string& address);
    int addMembership(const std::string& group, const std::string& interfaceAddress);
    int dropMembership(const std::string& group, const std::string& interfaceAddress);
    int setReceiveBufferSize(int bytes);
    int setSendBufferSize(int bytes);
    int receiveBufferSize() const;
    int sendBufferSize() const;

    /// The bound address and port (after `bind`, or after the first send); false when there is none.
    bool localAddress(std::string& address, std::uint16_t& port) const;
    bool remoteAddress(std::string& address, std::uint16_t& port) const;
    int fd() const noexcept { return fd_; }
    int family() const noexcept { return family_; }

private:
    int membership(bool add, const std::string& group, const std::string& interfaceAddress);
    /// Windows: start the receive that waits for the socket's address (bind, connect, the first send).
    void resumeReceive();
    IoLoop& loop_;
    int fd_ = -1;
    int family_ = 4;
    std::unique_ptr<FdWatcher> watcher_;
#if defined(_WIN32)
    // Windows: an overlapped receive in place of the watcher (udp.cpp).
    struct Receive;
    std::shared_ptr<Receive> receive_;
    bool receiving_ = false;
#endif
    OnMessage onMessage_;
    /// False once the socket is gone: a message handler may destroy the socket that is giving it datagrams.
    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
};

}  // namespace net
