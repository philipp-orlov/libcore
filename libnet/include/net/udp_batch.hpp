// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// A UDP socket for a protocol that moves many datagrams (a VPN, QUIC): many per system call in both directions, with
// the kernel's segmentation offloads (UDP_SEGMENT, UDP_GRO) when it has them. All memory is taken when the socket opens;
// sending and receiving allocate nothing. The owner watches fd() (net::FdWatcher). Linux.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

#include "net/address.hpp"

namespace net {

class UdpBatchSocket {
public:
    static constexpr std::size_t kMaxDatagram = 65507;

    struct Options {
        int family = 4;          ///< 4 or 6 (a 6 socket takes IPv6 only)
        std::uint16_t port = 0;  ///< 0: the system chooses
        std::uint32_t mark = 0;  ///< SO_MARK, for policy routing; 0: none (needs CAP_NET_ADMIN)
        int bufferBytes = 7 << 20; ///< asked for the socket's buffers each way; the system may give less
        bool offload = true;     ///< use UDP_SEGMENT and UDP_GRO when the kernel has them
    };

    UdpBatchSocket();
    ~UdpBatchSocket();
    UdpBatchSocket(const UdpBatchSocket&) = delete;
    UdpBatchSocket& operator=(const UdpBatchSocket&) = delete;

    /// 0, or an errno value.
    int open(const Options& options);
    void close();
    int fd() const noexcept;
    std::uint16_t localPort() const noexcept;

    /// Room for one datagram of up to `size` bytes (at most kMaxDatagram), to be
    /// written in place. Null when `size` is too large. The next reserve() or commit() ends its validity.
    std::uint8_t* reserve(std::size_t size) noexcept;
    /// Queues the reserved datagram. It leaves at flush(), or earlier when the queue is full.
    void commit(std::size_t size, const IpEndpoint& to) noexcept;
    /// reserve, copy and commit.
    bool send(const void* data, std::size_t size, const IpEndpoint& to) noexcept;
    /// Hands everything queued to the kernel. What the kernel does not take now is dropped, as UDP may.
    void flush() noexcept;

    /// Reads one batch and calls `handler(context, data, size, from)` for each datagram. `data` can be changed and is valid
    /// until the next receive(). Returns the datagrams read; 0: none wait.
    using Handler = void (*)(void* context, std::uint8_t* data, std::size_t size, const IpEndpoint& from);
    std::size_t receive(Handler handler, void* context);

    struct Stats {
        std::uint64_t datagramsIn = 0, datagramsOut = 0, callsIn = 0, callsOut = 0, dropped = 0;
    };
    const Stats& stats() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace net
