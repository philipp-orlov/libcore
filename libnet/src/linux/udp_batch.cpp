// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/udp_batch.hpp"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif

namespace net {

namespace {

constexpr std::size_t kMessages = 32;                ///< of one system call, either way
constexpr std::size_t kReceiveBuffer = 65536;        ///< a coalesced receive is at most this
constexpr std::size_t kSendBuffer = 1 << 20;         ///< the datagrams of one flush
constexpr std::size_t kMaxSegments = 64;             ///< the kernel's limit (UDP_MAX_SEGMENTS)
constexpr std::size_t kMaxSegmented = 65000;         ///< bytes of one segmented send
constexpr std::size_t kControlBytes = 64;

} // namespace

struct UdpBatchSocket::Impl {
    struct Message {
        IpEndpoint to;
        std::size_t offset, size, segment;
        std::size_t segments;
    };

    int fd = -1;
    int family = 4;
    bool segmentation = false;
    std::uint16_t port = 0;
    Stats stats;

    std::unique_ptr<std::uint8_t[]> receiveMemory{new std::uint8_t[kMessages * kReceiveBuffer]};
    std::unique_ptr<std::uint8_t[]> sendMemory{new std::uint8_t[kSendBuffer]};
    std::size_t sendUsed = 0;
    Message queue[kMessages];
    std::size_t queued = 0;

    mmsghdr headers[kMessages];
    iovec vectors[kMessages];
    sockaddr_storage names[kMessages];
    alignas(cmsghdr) std::uint8_t control[kMessages][kControlBytes];
    mmsghdr sendHeaders[kMessages];
    iovec sendVectors[kMessages];
    sockaddr_storage sendNames[kMessages];
    alignas(cmsghdr) std::uint8_t sendControl[kMessages][kControlBytes];
};

UdpBatchSocket::UdpBatchSocket() = default;
UdpBatchSocket::~UdpBatchSocket() { close(); }

int UdpBatchSocket::open(const Options& options) {
    close();
    auto impl = std::make_unique<Impl>();
    const int domain = options.family == 6 ? AF_INET6 : AF_INET;
    const int fd = ::socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return errno;
    impl->fd = fd;
    impl->family = options.family;
    const int on = 1;
    if (options.family == 6)
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
    if (options.mark && ::setsockopt(fd, SOL_SOCKET, SO_MARK, &options.mark, sizeof options.mark) != 0) {
        const int error = errno;
        ::close(fd);
        return error;
    }
    // The FORCE forms pass the system's limit, for a privileged process.
    for (const auto& [force, plain] : {std::pair{SO_RCVBUFFORCE, SO_RCVBUF}, std::pair{SO_SNDBUFFORCE, SO_SNDBUF}})
        if (::setsockopt(fd, SOL_SOCKET, force, &options.bufferBytes, sizeof(int)) != 0)
            ::setsockopt(fd, SOL_SOCKET, plain, &options.bufferBytes, sizeof(int));
    if (options.offload) {
        int segment = 0;
        socklen_t length = sizeof segment;
        impl->segmentation = ::getsockopt(fd, SOL_UDP, UDP_SEGMENT, &segment, &length) == 0;
        ::setsockopt(fd, SOL_UDP, UDP_GRO, &on, sizeof on);
    }
    IpEndpoint any;
    any.address.family = std::uint8_t(options.family);
    any.port = options.port;
    sockaddr_storage address;
    socklen_t length = any.toSockaddr(address);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&address), length) != 0) {
        const int error = errno;
        ::close(fd);
        return error;
    }
    length = sizeof address;
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0)
        impl->port = IpEndpoint::from(reinterpret_cast<sockaddr*>(&address)).port;
    impl_ = std::move(impl);
    return 0;
}

void UdpBatchSocket::close() {
    if (impl_)
        ::close(impl_->fd);
    impl_.reset();
}

int UdpBatchSocket::fd() const noexcept { return impl_ ? impl_->fd : -1; }
std::uint16_t UdpBatchSocket::localPort() const noexcept { return impl_ ? impl_->port : 0; }
const UdpBatchSocket::Stats& UdpBatchSocket::stats() const noexcept {
    static const Stats kNone;
    return impl_ ? impl_->stats : kNone;
}

std::uint8_t* UdpBatchSocket::reserve(std::size_t size) noexcept {
    if (!impl_ || size > kMaxDatagram)
        return nullptr;
    if (impl_->sendUsed + size > kSendBuffer)
        flush();
    return impl_->sendMemory.get() + impl_->sendUsed;
}

void UdpBatchSocket::commit(std::size_t size, const IpEndpoint& to) noexcept {
    Impl& s = *impl_;
    if (s.segmentation && s.queued && size) {
        // The datagram joins the last send when it goes to the same place and every one before it there was as long as the
        // first; one that is shorter must be the last.
        Impl::Message& last = s.queue[s.queued - 1];
        if (last.to == to && size <= last.segment && last.size == last.segment * last.segments &&
            last.segments < kMaxSegments && last.size + size <= kMaxSegmented && last.offset + last.size == s.sendUsed) {
            last.size += size;
            ++last.segments;
            s.sendUsed += size;
            return;
        }
    }
    if (s.queued == kMessages) {
        // The bytes just written stay where they are: move them to the start once the others have gone.
        const std::size_t at = s.sendUsed;
        flush();
        std::memmove(s.sendMemory.get(), s.sendMemory.get() + at, size);
    }
    s.queue[s.queued++] = {to, s.sendUsed, size, size, 1};
    s.sendUsed += size;
}

bool UdpBatchSocket::send(const void* data, std::size_t size, const IpEndpoint& to) noexcept {
    std::uint8_t* out = reserve(size);
    if (!out)
        return false;
    std::memcpy(out, data, size);
    commit(size, to);
    return true;
}

void UdpBatchSocket::flush() noexcept {
    if (!impl_ || !impl_->queued)
        return;
    Impl& s = *impl_;
    for (std::size_t i = 0; i < s.queued; ++i) {
        const Impl::Message& m = s.queue[i];
        s.sendVectors[i] = {s.sendMemory.get() + m.offset, m.size};
        msghdr& h = s.sendHeaders[i].msg_hdr;
        std::memset(&h, 0, sizeof h);
        h.msg_name = &s.sendNames[i];
        h.msg_namelen = m.to.toSockaddr(s.sendNames[i], s.family == 6);
        h.msg_iov = &s.sendVectors[i];
        h.msg_iovlen = 1;
        if (m.segments > 1) {
            h.msg_control = s.sendControl[i];
            h.msg_controllen = CMSG_SPACE(sizeof(std::uint16_t));
            cmsghdr* c = CMSG_FIRSTHDR(&h);
            c->cmsg_level = SOL_UDP;
            c->cmsg_type = UDP_SEGMENT;
            c->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
            const std::uint16_t segment = std::uint16_t(m.segment);
            std::memcpy(CMSG_DATA(c), &segment, sizeof segment);
        }
    }
    for (std::size_t done = 0; done < s.queued;) {
        const int n = ::sendmmsg(s.fd, s.sendHeaders + done, unsigned(s.queued - done), 0);
        ++s.stats.callsOut;
        if (n > 0) {
            for (int i = 0; i < n; ++i)
                s.stats.datagramsOut += s.queue[done + std::size_t(i)].segments;
            done += std::size_t(n);
            continue;
        }
        if (errno == EINTR)
            continue;
        const Impl::Message& m = s.queue[done];
        if ((errno == EIO || errno == EMSGSIZE || errno == EINVAL) && m.segments > 1) {
            // EIO: the device cannot segment (no checksum offload), so stop asking. The others: this path carries less than
            // a datagram, which IP splits when it goes alone, but not when the kernel would segment. One at a time then.
            if (errno == EIO)
                s.segmentation = false;
            for (std::size_t at = 0; at < m.size; at += m.segment) {
                ++s.stats.callsOut;
                if (::sendto(s.fd, s.sendMemory.get() + m.offset + at, std::min(m.segment, m.size - at), 0,
                             reinterpret_cast<sockaddr*>(&s.sendNames[done]), s.sendHeaders[done].msg_hdr.msg_namelen) > 0)
                    ++s.stats.datagramsOut;
                else
                    ++s.stats.dropped;
            }
        } else {
            s.stats.dropped += m.segments;
        }
        ++done; // this one failed (no route, buffer full): the others may go
    }
    s.queued = 0;
    s.sendUsed = 0;
}

std::size_t UdpBatchSocket::receive(Handler handler, void* context) {
    if (!impl_)
        return 0;
    Impl& s = *impl_;
    for (std::size_t i = 0; i < kMessages; ++i) {
        s.vectors[i] = {s.receiveMemory.get() + i * kReceiveBuffer, kReceiveBuffer};
        msghdr& h = s.headers[i].msg_hdr;
        std::memset(&h, 0, sizeof h);
        h.msg_name = &s.names[i];
        h.msg_namelen = sizeof s.names[i];
        h.msg_iov = &s.vectors[i];
        h.msg_iovlen = 1;
        h.msg_control = s.control[i];
        h.msg_controllen = kControlBytes;
    }
    int n;
    do
        n = ::recvmmsg(s.fd, s.headers, kMessages, MSG_DONTWAIT, nullptr);
    while (n < 0 && errno == EINTR);
    ++s.stats.callsIn;
    if (n <= 0)
        return 0;
    std::size_t datagrams = 0;
    for (int i = 0; i < n; ++i) {
        msghdr& h = s.headers[i].msg_hdr;
        const std::size_t size = s.headers[i].msg_len;
        std::size_t segment = size;
        for (cmsghdr* c = CMSG_FIRSTHDR(&h); c; c = CMSG_NXTHDR(&h, c))
            if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
                int value;
                std::memcpy(&value, CMSG_DATA(c), sizeof value);
                if (value > 0)
                    segment = std::size_t(value);
            }
        const IpEndpoint from = IpEndpoint::from(reinterpret_cast<sockaddr*>(&s.names[i]));
        std::uint8_t* data = static_cast<std::uint8_t*>(s.vectors[i].iov_base);
        for (std::size_t at = 0; at < size; at += segment) {
            handler(context, data + at, std::min(segment, size - at), from);
            ++datagrams;
        }
    }
    s.stats.datagramsIn += datagrams;
    return std::max<std::size_t>(datagrams, 1);
}

} // namespace net
