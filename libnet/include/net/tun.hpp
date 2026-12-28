// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// A TUN device: IP packets of the system, read and written by this process. With the kernel's offloads a TCP stream crosses
// the boundary in pieces of up to 64 KiB: read() cuts them into packets of the device's MTU, write() joins the packets of
// one stream again. All memory is taken when the device opens. The owner watches fd() (net::FdWatcher). Linux; needs
// CAP_NET_ADMIN.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace net {

class Tun {
public:
    struct Options {
        std::string name;    ///< at most 15 characters; "%d" in it is a number the system chooses
        bool offload = true; ///< segmentation offloads for TCP
    };

    Tun();
    ~Tun();
    Tun(const Tun&) = delete;
    Tun& operator=(const Tun&) = delete;

    /// 0, or an errno value. The device is down and has no address yet: see net/netlink.hpp.
    int open(const Options& options);
    /// The device goes away with its addresses and routes.
    void close();
    int fd() const noexcept;
    const std::string& name() const noexcept;

    /// Reads once and calls `handler(context, packet, size)` for each packet, its checksums filled in. The packet can be
    /// changed, and is valid during the call only. False when nothing waits.
    using Handler = void (*)(void* context, std::uint8_t* packet, std::size_t size);
    bool read(Handler handler, void* context);
    /// Why the last read() failed when that will not pass, like EBADFD after someone deleted the device: fd() is readable
    /// all the time then. Close, and open again. 0: it works.
    int error() const noexcept;

    /// Gives a packet to the system, now or at flush(): `packet` stays valid, and is this object's to change, until then.
    void write(std::uint8_t* packet, std::size_t size) noexcept;
    void flush() noexcept;

    struct Stats {
        std::uint64_t packetsIn = 0, packetsOut = 0, callsIn = 0, callsOut = 0, dropped = 0;
    };
    const Stats& stats() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/// The ones' complement sum of the Internet checksum over `size` bytes, added to `sum`; and the 16 bits it folds to, in
/// the byte order of the wire (store them with memcpy; complement them first for a checksum field).
std::uint64_t checksumAdd(const void* data, std::size_t size, std::uint64_t sum = 0) noexcept;
std::uint16_t checksumFold(std::uint64_t sum) noexcept;
/// The sum of the pseudo header of TCP or UDP for the IP packet `ip` with a transport part of `size` bytes.
std::uint64_t checksumPseudoHeader(const std::uint8_t* ip, std::uint8_t protocol, std::size_t size) noexcept;

} // namespace net
