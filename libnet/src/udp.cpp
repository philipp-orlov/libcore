// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/udp.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace net {

namespace {

/// `address` (a literal; empty for any) and `port` as a socket address of `family`; false when it is not one.
bool toAddress(int family, const std::string& address, std::uint16_t port, sockaddr_storage& out, socklen_t& length)
{
    out = sockaddr_storage{};
    if (family == 6) {
        auto* a = reinterpret_cast<sockaddr_in6*>(&out);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        length = sizeof(sockaddr_in6);
        if (address.empty())
            return true;
        if (inet_pton(AF_INET6, address.c_str(), &a->sin6_addr) == 1)
            return true;
        // An IPv4 address on an IPv6 socket: its mapped form.
        in_addr v4;
        if (inet_pton(AF_INET, address.c_str(), &v4) != 1)
            return false;
        a->sin6_addr.s6_addr[10] = a->sin6_addr.s6_addr[11] = 0xff;
        std::memcpy(&a->sin6_addr.s6_addr[12], &v4, 4);
        return true;
    }
    auto* a = reinterpret_cast<sockaddr_in*>(&out);
    a->sin_family = AF_INET;
    a->sin_port = htons(port);
    length = sizeof(sockaddr_in);
    if (address.empty())
        return true;
    if (address == "localhost") {
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return true;
    }
    return inet_pton(AF_INET, address.c_str(), &a->sin_addr) == 1;
}

bool fromAddress(const sockaddr_storage& ss, std::string& address, std::uint16_t& port, int& family)
{
    char text[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET) {
        const auto* a = reinterpret_cast<const sockaddr_in*>(&ss);
        inet_ntop(AF_INET, &a->sin_addr, text, sizeof text);
        port = ntohs(a->sin_port);
        family = 4;
    } else if (ss.ss_family == AF_INET6) {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&ss);
        inet_ntop(AF_INET6, &a->sin6_addr, text, sizeof text);
        port = ntohs(a->sin6_port);
        family = 6;
    } else {
        return false;
    }
    address = text;
    return true;
}

int result(int rc) { return rc == 0 ? 0 : errno; }

}  // namespace

UdpSocket::UdpSocket(IoLoop& loop, int family, bool reuseAddress, bool ipv6Only) : loop_(loop), family_(family == 6 ? 6 : 4)
{
    fd_ = ::socket(family_ == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd_ < 0)
        return;
    const int one = 1;
    if (reuseAddress) {
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    }
    if (family_ == 6) {
        const int only = ipv6Only ? 1 : 0;
        ::setsockopt(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only);
    }
    watcher_ = std::make_unique<FdWatcher>(loop_, fd_);
}

UdpSocket::~UdpSocket()
{
    *alive_ = false;
    close();
}

void UdpSocket::close()
{
    if (watcher_) {
        watcher_->stop();
        watcher_.reset();
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

int UdpSocket::bind(const std::string& address, std::uint16_t port)
{
    sockaddr_storage ss;
    socklen_t len;
    if (fd_ < 0)
        return EBADF;
    if (!toAddress(family_, address, port, ss, len))
        return EINVAL;
    return result(::bind(fd_, reinterpret_cast<sockaddr*>(&ss), len));
}

int UdpSocket::connect(const std::string& address, std::uint16_t port)
{
    sockaddr_storage ss;
    socklen_t len;
    if (fd_ < 0)
        return EBADF;
    if (!toAddress(family_, address.empty() ? (family_ == 6 ? "::1" : "127.0.0.1") : address, port, ss, len))
        return EINVAL;
    return result(::connect(fd_, reinterpret_cast<sockaddr*>(&ss), len));
}

int UdpSocket::disconnect()
{
    sockaddr none{};
    none.sa_family = AF_UNSPEC;
    return result(::connect(fd_, &none, sizeof none));
}

int UdpSocket::sendTo(const void* data, std::size_t size, const std::string& address, std::uint16_t port)
{
    sockaddr_storage ss;
    socklen_t len;
    if (fd_ < 0)
        return EBADF;
    if (!toAddress(family_, address.empty() ? (family_ == 6 ? "::1" : "127.0.0.1") : address, port, ss, len))
        return EINVAL;
    for (;;) {
        const ssize_t n = ::sendto(fd_, data, size, 0, reinterpret_cast<sockaddr*>(&ss), len);
        if (n >= 0)
            return 0;
        if (errno != EINTR)
            return errno;
    }
}

int UdpSocket::send(const void* data, std::size_t size)
{
    for (;;) {
        const ssize_t n = ::send(fd_, data, size, 0);
        if (n >= 0)
            return 0;
        if (errno != EINTR)
            return errno;
    }
}

void UdpSocket::start(OnMessage onMessage)
{
    onMessage_ = std::move(onMessage);
    if (!watcher_)
        return;
    watcher_->start(FdWatcher::Readable, [this, alive = alive_](std::uint32_t) {
        unsigned char buf[65536];
        // A few datagrams each wake-up, so that one busy sender cannot hold the loop. The handler may close or destroy
        // the socket: `alive` is looked at before the socket is.
        for (int i = 0; i < 64 && *alive && fd_ >= 0; ++i) {
            sockaddr_storage from{};
            socklen_t len = sizeof from;
            const ssize_t n = ::recvfrom(fd_, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &len);
            if (n < 0)
                return;
            std::string address;
            std::uint16_t port = 0;
            int family = 4;
            fromAddress(from, address, port, family);
            if (family == 6 && address.rfind("::ffff:", 0) == 0 && address.find('.') != std::string::npos) {
                address = address.substr(7);  // an IPv4 sender on an IPv6 socket, as the IPv4 address
                family = 4;
            }
            if (onMessage_)
                onMessage_(buf, std::size_t(n), address, port, family);
        }
    });
}

void UdpSocket::stop()
{
    if (watcher_)
        watcher_->stop();
}

int UdpSocket::setBroadcast(bool on)
{
    const int v = on ? 1 : 0;
    return result(::setsockopt(fd_, SOL_SOCKET, SO_BROADCAST, &v, sizeof v));
}

int UdpSocket::setTtl(int ttl)
{
    return family_ == 6 ? result(::setsockopt(fd_, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl))
                        : result(::setsockopt(fd_, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl));
}

int UdpSocket::setMulticastTtl(int ttl)
{
    if (family_ == 6)
        return result(::setsockopt(fd_, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &ttl, sizeof ttl));
    const unsigned char v = static_cast<unsigned char>(ttl);
    return result(::setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_TTL, &v, sizeof v));
}

int UdpSocket::setMulticastLoopback(bool on)
{
    if (family_ == 6) {
        const unsigned v = on ? 1 : 0;
        return result(::setsockopt(fd_, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &v, sizeof v));
    }
    const unsigned char v = on ? 1 : 0;
    return result(::setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_LOOP, &v, sizeof v));
}

int UdpSocket::setMulticastInterface(const std::string& address)
{
    if (family_ == 6) {
        const unsigned index = address.empty() ? 0 : unsigned(std::strtoul(address.c_str() + (address.find('%') + 1), nullptr, 10));
        return result(::setsockopt(fd_, IPPROTO_IPV6, IPV6_MULTICAST_IF, &index, sizeof index));
    }
    in_addr a{};
    if (inet_pton(AF_INET, address.c_str(), &a) != 1)
        return EINVAL;
    return result(::setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_IF, &a, sizeof a));
}

int UdpSocket::membership(bool add, const std::string& group, const std::string& interfaceAddress)
{
    if (family_ == 6) {
        ipv6_mreq m{};
        if (inet_pton(AF_INET6, group.c_str(), &m.ipv6mr_multiaddr) != 1)
            return EINVAL;
        return result(::setsockopt(fd_, IPPROTO_IPV6, add ? IPV6_ADD_MEMBERSHIP : IPV6_DROP_MEMBERSHIP, &m, sizeof m));
    }
    ip_mreq m{};
    if (inet_pton(AF_INET, group.c_str(), &m.imr_multiaddr) != 1)
        return EINVAL;
    m.imr_interface.s_addr = htonl(INADDR_ANY);
    if (!interfaceAddress.empty() && inet_pton(AF_INET, interfaceAddress.c_str(), &m.imr_interface) != 1)
        return EINVAL;
    return result(::setsockopt(fd_, IPPROTO_IP, add ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP, &m, sizeof m));
}

int UdpSocket::addMembership(const std::string& group, const std::string& interfaceAddress) { return membership(true, group, interfaceAddress); }
int UdpSocket::dropMembership(const std::string& group, const std::string& interfaceAddress) { return membership(false, group, interfaceAddress); }

int UdpSocket::setReceiveBufferSize(int bytes) { return result(::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes)); }
int UdpSocket::setSendBufferSize(int bytes) { return result(::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof bytes)); }

int UdpSocket::receiveBufferSize() const
{
    int v = 0;
    socklen_t len = sizeof v;
    ::getsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &v, &len);
    return v;
}

int UdpSocket::sendBufferSize() const
{
    int v = 0;
    socklen_t len = sizeof v;
    ::getsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &v, &len);
    return v;
}

bool UdpSocket::localAddress(std::string& address, std::uint16_t& port) const
{
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    int family = 4;
    return fd_ >= 0 && ::getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &len) == 0 && fromAddress(ss, address, port, family);
}

bool UdpSocket::remoteAddress(std::string& address, std::uint16_t& port) const
{
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    int family = 4;
    return fd_ >= 0 && ::getpeername(fd_, reinterpret_cast<sockaddr*>(&ss), &len) == 0 && fromAddress(ss, address, port, family);
}

}  // namespace net
