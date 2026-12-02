// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/udp.hpp"

#if defined(_WIN32)
#include <mstcpip.h>

#include "sys/errno.hpp"
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace net {

namespace {

#if defined(_WIN32)
SOCKET socketOf(int fd) { return SOCKET(fd); }
int lastError() { return sys::errnoOfWin32(WSAGetLastError()); }
void closeFd(int fd) { ::closesocket(SOCKET(fd)); }
int setOption(int fd, int level, int name, const void* value, int length)
{
    return ::setsockopt(SOCKET(fd), level, name, static_cast<const char*>(value), length);
}
int getOption(int fd, int level, int name, void* value, socklen_t* length)
{
    return ::getsockopt(SOCKET(fd), level, name, static_cast<char*>(value), length);
}
#else
int socketOf(int fd) { return fd; }
int lastError() { return errno; }
void closeFd(int fd) { ::close(fd); }
int setOption(int fd, int level, int name, const void* value, socklen_t length) { return ::setsockopt(fd, level, name, value, length); }
int getOption(int fd, int level, int name, void* value, socklen_t* length) { return ::getsockopt(fd, level, name, value, length); }
#endif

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

int result(int rc) { return rc == 0 ? 0 : lastError(); }

/// An IPv4 sender on an IPv6 socket, as the IPv4 address.
void unmap(std::string& address, int& family)
{
    if (family == 6 && address.rfind("::ffff:", 0) == 0 && address.find('.') != std::string::npos) {
        address = address.substr(7);
        family = 4;
    }
}

}  // namespace

UdpSocket::UdpSocket(IoLoop& loop, int family, bool reuseAddress, bool ipv6Only) : loop_(loop), family_(family == 6 ? 6 : 4)
{
#if defined(_WIN32)
    const SOCKET s = ::WSASocketW(family_ == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                                  WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET)
        return;
    fd_ = int(s);
    // Without this, a datagram to a port nobody listens on ends the next receive with WSAECONNRESET (not so on Linux).
    BOOL no = FALSE;
    DWORD bytes = 0;
    ::WSAIoctl(s, SIO_UDP_CONNRESET, &no, sizeof no, nullptr, 0, &bytes, nullptr, nullptr);
    loop_.associate(reinterpret_cast<HANDLE>(s));
#else
#if defined(__APPLE__)
    // (macOS has no SOCK_NONBLOCK and no SOCK_CLOEXEC.)
    fd_ = ::socket(family_ == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd_ < 0)
        return;
    sys::setNonBlocking(fd_);
    ::fcntl(fd_, F_SETFD, FD_CLOEXEC);
#else
    fd_ = ::socket(family_ == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd_ < 0)
        return;
#endif
#endif
    const int one = 1;
    if (reuseAddress) {
        setOption(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
        setOption(fd_, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    }
    if (family_ == 6) {
        const int only = ipv6Only ? 1 : 0;
        setOption(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only);
    }
#if !defined(_WIN32)
    watcher_ = std::make_unique<FdWatcher>(loop_, fd_);
#endif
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
        closeFd(fd_);  // on Windows a receive still pending ends, aborted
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
    const int e = result(::bind(socketOf(fd_), reinterpret_cast<sockaddr*>(&ss), len));
    if (!e)
        resumeReceive();
    return e;
}

int UdpSocket::connect(const std::string& address, std::uint16_t port)
{
    sockaddr_storage ss;
    socklen_t len;
    if (fd_ < 0)
        return EBADF;
    if (!toAddress(family_, address.empty() ? (family_ == 6 ? "::1" : "127.0.0.1") : address, port, ss, len))
        return EINVAL;
    const int e = result(::connect(socketOf(fd_), reinterpret_cast<sockaddr*>(&ss), len));
    if (!e)
        resumeReceive();
    return e;
}

int UdpSocket::disconnect()
{
#if defined(_WIN32)
    // Windows ends a datagram socket's association by a connect to the null address of its family.
    sockaddr_storage none{};
    none.ss_family = family_ == 6 ? AF_INET6 : AF_INET;
    return result(::connect(socketOf(fd_), reinterpret_cast<sockaddr*>(&none),
                            family_ == 6 ? int(sizeof(sockaddr_in6)) : int(sizeof(sockaddr_in))));
#else
    sockaddr none{};
    none.sa_family = AF_UNSPEC;
#if defined(__APPLE__)
    // macOS ends the association and then answers EAFNOSUPPORT.
    if (::connect(fd_, &none, sizeof none) != 0 && errno != EAFNOSUPPORT)
        return errno;
    return 0;
#else
    return result(::connect(fd_, &none, sizeof none));
#endif
#endif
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
        const auto n = ::sendto(socketOf(fd_), static_cast<const char*>(data), int(size), 0, reinterpret_cast<sockaddr*>(&ss), len);
        if (n >= 0) {
            resumeReceive();  // the first send binds the socket
            return 0;
        }
        if (lastError() != EINTR)
            return lastError();
    }
}

int UdpSocket::send(const void* data, std::size_t size)
{
    for (;;) {
        const auto n = ::send(socketOf(fd_), static_cast<const char*>(data), int(size), 0);
        if (n >= 0)
            return 0;
        if (lastError() != EINTR)
            return lastError();
    }
}

#if defined(_WIN32)
// One overlapped receive at a time, started again when it completes for as long as the socket is started. It owns
// what the system writes into, and lives until its last receive has ended (closing the socket ends one).
struct UdpSocket::Receive : std::enable_shared_from_this<UdpSocket::Receive>
{
    Completion op;
    WSABUF buffer{};
    unsigned char data[65536];
    sockaddr_storage from{};
    int fromLength = 0;
    DWORD flags = 0;
    bool busy = false;

    void submit(UdpSocket* owner, std::shared_ptr<bool> alive)
    {
        op.reset();
        buffer.buf = reinterpret_cast<char*>(data);
        buffer.len = sizeof data;
        fromLength = sizeof from;
        flags = 0;
        op.done = [self = shared_from_this(), owner, alive](unsigned long bytes, unsigned long error) {
            // `busy` stays set while the datagram is handed over: a send from the handler (resumeReceive) must not start
            // a receive of its own on the OVERLAPPED this one is about to use again.
            if (!*alive || owner->fd_ < 0 || !owner->receiving_) {
                self->busy = false;
                return;
            }
            if (!error) {
                std::string address;
                std::uint16_t port = 0;
                int family = 4;
                fromAddress(self->from, address, port, family);
                unmap(address, family);
                if (owner->onMessage_)
                    owner->onMessage_(self->data, std::size_t(bytes), address, port, family);
                if (!*alive || owner->fd_ < 0 || !owner->receiving_) {
                    self->busy = false;
                    return;
                }
            }
            self->busy = false;
            self->submit(owner, alive);
        };
        busy = true;
        if (::WSARecvFrom(SOCKET(owner->fd_), &buffer, 1, nullptr, &flags, reinterpret_cast<sockaddr*>(&from), &fromLength,
                          &op, nullptr) != 0 &&
            WSAGetLastError() != WSA_IO_PENDING) {
            busy = false;
            op.done = nullptr;  // no completion comes
        }
    }
};
#endif

void UdpSocket::resumeReceive()
{
#if defined(_WIN32)
    // A receive started before the socket had an address was refused: it starts once there is one.
    if (receiving_ && fd_ >= 0 && receive_ && !receive_->busy)
        receive_->submit(this, alive_);
#endif
}

void UdpSocket::start(OnMessage onMessage)
{
    onMessage_ = std::move(onMessage);
#if defined(_WIN32)
    receiving_ = true;
    if (fd_ < 0)
        return;
    if (!receive_)
        receive_ = std::make_shared<Receive>();
    if (!receive_->busy)
        receive_->submit(this, alive_);
#else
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
            unmap(address, family);
            if (onMessage_)
                onMessage_(buf, std::size_t(n), address, port, family);
        }
    });
#endif
}

void UdpSocket::stop()
{
#if defined(_WIN32)
    receiving_ = false;  // a receive already pending ends, and its datagram is dropped
#endif
    if (watcher_)
        watcher_->stop();
}

int UdpSocket::setBroadcast(bool on)
{
    const int v = on ? 1 : 0;
    return result(setOption(fd_, SOL_SOCKET, SO_BROADCAST, &v, sizeof v));
}

int UdpSocket::setTtl(int ttl)
{
    return family_ == 6 ? result(setOption(fd_, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl))
                        : result(setOption(fd_, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl));
}

int UdpSocket::setMulticastTtl(int ttl)
{
    if (family_ == 6)
        return result(setOption(fd_, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &ttl, sizeof ttl));
    const unsigned char v = static_cast<unsigned char>(ttl);
    return result(setOption(fd_, IPPROTO_IP, IP_MULTICAST_TTL, &v, sizeof v));
}

int UdpSocket::setMulticastLoopback(bool on)
{
    if (family_ == 6) {
        const unsigned v = on ? 1 : 0;
        return result(setOption(fd_, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &v, sizeof v));
    }
    const unsigned char v = on ? 1 : 0;
    return result(setOption(fd_, IPPROTO_IP, IP_MULTICAST_LOOP, &v, sizeof v));
}

int UdpSocket::setMulticastInterface(const std::string& address)
{
    if (family_ == 6) {
        const unsigned index = address.empty() ? 0 : unsigned(std::strtoul(address.c_str() + (address.find('%') + 1), nullptr, 10));
        return result(setOption(fd_, IPPROTO_IPV6, IPV6_MULTICAST_IF, &index, sizeof index));
    }
    in_addr a{};
    if (inet_pton(AF_INET, address.c_str(), &a) != 1)
        return EINVAL;
    return result(setOption(fd_, IPPROTO_IP, IP_MULTICAST_IF, &a, sizeof a));
}

int UdpSocket::membership(bool add, const std::string& group, const std::string& interfaceAddress)
{
    if (family_ == 6) {
        ipv6_mreq m{};
        if (inet_pton(AF_INET6, group.c_str(), &m.ipv6mr_multiaddr) != 1)
            return EINVAL;
#if defined(__APPLE__)  // the names of RFC 3493; macOS has only these
        return result(setOption(fd_, IPPROTO_IPV6, add ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP, &m, sizeof m));
#else
        return result(setOption(fd_, IPPROTO_IPV6, add ? IPV6_ADD_MEMBERSHIP : IPV6_DROP_MEMBERSHIP, &m, sizeof m));
#endif
    }
    ip_mreq m{};
    if (inet_pton(AF_INET, group.c_str(), &m.imr_multiaddr) != 1)
        return EINVAL;
    m.imr_interface.s_addr = htonl(INADDR_ANY);
    if (!interfaceAddress.empty() && inet_pton(AF_INET, interfaceAddress.c_str(), &m.imr_interface) != 1)
        return EINVAL;
    return result(setOption(fd_, IPPROTO_IP, add ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP, &m, sizeof m));
}

int UdpSocket::addMembership(const std::string& group, const std::string& interfaceAddress) { return membership(true, group, interfaceAddress); }
int UdpSocket::dropMembership(const std::string& group, const std::string& interfaceAddress) { return membership(false, group, interfaceAddress); }

int UdpSocket::setReceiveBufferSize(int bytes) { return result(setOption(fd_, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes)); }
int UdpSocket::setSendBufferSize(int bytes) { return result(setOption(fd_, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof bytes)); }

int UdpSocket::receiveBufferSize() const
{
    int v = 0;
    socklen_t len = sizeof v;
    getOption(fd_, SOL_SOCKET, SO_RCVBUF, &v, &len);
    return v;
}

int UdpSocket::sendBufferSize() const
{
    int v = 0;
    socklen_t len = sizeof v;
    getOption(fd_, SOL_SOCKET, SO_SNDBUF, &v, &len);
    return v;
}

bool UdpSocket::localAddress(std::string& address, std::uint16_t& port) const
{
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    int family = 4;
    return fd_ >= 0 && ::getsockname(socketOf(fd_), reinterpret_cast<sockaddr*>(&ss), &len) == 0 && fromAddress(ss, address, port, family);
}

bool UdpSocket::remoteAddress(std::string& address, std::uint16_t& port) const
{
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    int family = 4;
    return fd_ >= 0 && ::getpeername(socketOf(fd_), reinterpret_cast<sockaddr*>(&ss), &len) == 0 && fromAddress(ss, address, port, family);
}

}  // namespace net
