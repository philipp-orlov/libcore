// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/netlink.hpp"

#include <errno.h>
#include <ifaddrs.h>
#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

namespace net {

struct Netlink::Request {
    alignas(nlmsghdr) std::uint8_t bytes[512] = {};

    template <class Body>
    Body& begin(std::uint16_t type, std::uint16_t flags) {
        header().nlmsg_len = NLMSG_LENGTH(sizeof(Body));
        header().nlmsg_type = type;
        header().nlmsg_flags = std::uint16_t(NLM_F_REQUEST | NLM_F_ACK | flags);
        return *static_cast<Body*>(NLMSG_DATA(&header()));
    }
    nlmsghdr& header() { return *reinterpret_cast<nlmsghdr*>(bytes); }
    void attribute(std::uint16_t type, const void* data, std::size_t size) {
        auto* a = reinterpret_cast<rtattr*>(bytes + NLMSG_ALIGN(header().nlmsg_len));
        a->rta_type = type;
        a->rta_len = std::uint16_t(RTA_LENGTH(size));
        std::memcpy(RTA_DATA(a), data, size);
        header().nlmsg_len = std::uint32_t(NLMSG_ALIGN(header().nlmsg_len) + RTA_ALIGN(a->rta_len));
    }
    void attribute(std::uint16_t type, std::uint32_t value) { attribute(type, &value, sizeof value); }
};

namespace {

unsigned char familyOf(const IpAddress& a) { return a.is4() ? AF_INET : AF_INET6; }
std::size_t sizeOf(const IpAddress& a) { return a.is4() ? 4 : 16; }

} // namespace

Netlink::Netlink() : fd_(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)) {}
Netlink::~Netlink() {
    if (fd_ >= 0)
        ::close(fd_);
}

int Netlink::talk(Request& request) {
    if (fd_ < 0)
        return EBADF;
    request.header().nlmsg_seq = ++sequence_;
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(fd_, request.bytes, request.header().nlmsg_len, 0, reinterpret_cast<sockaddr*>(&kernel), sizeof kernel) < 0)
        return errno;
    for (;;) {
        alignas(nlmsghdr) std::uint8_t answer[4096];
        const ssize_t n = ::recv(fd_, answer, sizeof answer, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        std::size_t left = std::size_t(n);
        for (auto* h = reinterpret_cast<nlmsghdr*>(answer); NLMSG_OK(h, left); h = NLMSG_NEXT(h, left))
            if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_seq == sequence_)
                return -static_cast<nlmsgerr*>(NLMSG_DATA(h))->error;
    }
}

int Netlink::linkUp(int interfaceIndex, int mtu) {
    Request r;
    auto& link = r.begin<ifinfomsg>(RTM_NEWLINK, 0);
    link.ifi_family = AF_UNSPEC;
    link.ifi_index = interfaceIndex;
    link.ifi_flags = link.ifi_change = IFF_UP;
    r.attribute(IFLA_MTU, std::uint32_t(mtu));
    return talk(r);
}

int Netlink::addAddress(int interfaceIndex, const IpPrefix& address) {
    Request r;
    auto& a = r.begin<ifaddrmsg>(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE);
    a.ifa_family = familyOf(address.address);
    a.ifa_prefixlen = address.length;
    a.ifa_index = std::uint32_t(interfaceIndex);
    if (address.address.is6())
        a.ifa_flags = IFA_F_NODAD;
    r.attribute(IFA_LOCAL, address.address.bytes, sizeOf(address.address));
    r.attribute(IFA_ADDRESS, address.address.bytes, sizeOf(address.address));
    return talk(r);
}

int Netlink::removeAddress(int interfaceIndex, const IpPrefix& address) {
    Request r;
    auto& a = r.begin<ifaddrmsg>(RTM_DELADDR, 0);
    a.ifa_family = familyOf(address.address);
    a.ifa_prefixlen = address.length;
    a.ifa_index = std::uint32_t(interfaceIndex);
    r.attribute(IFA_LOCAL, address.address.bytes, sizeOf(address.address));
    return talk(r);
}

namespace {

template <class Request>
void routeRequest(Request& r, std::uint16_t type, std::uint16_t flags, const IpPrefix& to, int index, std::uint32_t table) {
    auto& route = r.template begin<rtmsg>(type, flags);
    route.rtm_family = familyOf(to.address);
    route.rtm_dst_len = to.length;
    route.rtm_table = table < 256 ? static_cast<unsigned char>(table) : static_cast<unsigned char>(RT_TABLE_UNSPEC);
    route.rtm_protocol = RTPROT_STATIC;
    route.rtm_scope = to.address.is4() && index ? RT_SCOPE_LINK : RT_SCOPE_UNIVERSE;
    route.rtm_type = index ? RTN_UNICAST : RTN_THROW;
    if (to.length)
        r.attribute(RTA_DST, to.masked().address.bytes, sizeOf(to.address));
    if (index)
        r.attribute(RTA_OIF, std::uint32_t(index));
    r.attribute(RTA_TABLE, table);
}

template <class Request>
void ruleRequest(Request& r, std::uint16_t type, std::uint16_t flags, const Netlink::Rule& rule) {
    auto& h = r.template begin<fib_rule_hdr>(type, flags);
    h.family = rule.family == 4 ? AF_INET : AF_INET6;
    h.action = FR_ACT_TO_TBL;
    h.table = rule.table < 256 ? static_cast<unsigned char>(rule.table) : static_cast<unsigned char>(RT_TABLE_UNSPEC);
    r.attribute(FRA_PRIORITY, rule.priority);
    r.attribute(FRA_TABLE, rule.table);
    if (rule.markMask) {
        r.attribute(FRA_FWMARK, rule.mark);
        r.attribute(FRA_FWMASK, rule.markMask);
    }
}

} // namespace

int Netlink::setRoute(const IpPrefix& destination, int interfaceIndex, std::uint32_t table) {
    Request r;
    routeRequest(r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, destination, interfaceIndex, table);
    return talk(r);
}

int Netlink::addRoute(const IpPrefix& destination, int interfaceIndex, std::uint32_t table) {
    Request r;
    routeRequest(r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, destination, interfaceIndex, table);
    return talk(r);
}

int Netlink::removeRoute(const IpPrefix& destination, int interfaceIndex, std::uint32_t table) {
    Request r;
    routeRequest(r, RTM_DELROUTE, 0, destination, interfaceIndex, table);
    return talk(r);
}

int Netlink::addRule(const Rule& rule) {
    Request r;
    ruleRequest(r, RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, rule);
    return talk(r);
}

int Netlink::removeRule(const Rule& rule) {
    Request r;
    ruleRequest(r, RTM_DELRULE, 0, rule);
    return talk(r);
}

std::vector<Interface> listInterfaces() {
    std::vector<Interface> out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        return out;
    for (const ifaddrs* a = list; a; a = a->ifa_next) {
        if (!a->ifa_addr || !(a->ifa_flags & IFF_UP))
            continue;
        const IpAddress address = IpEndpoint::from(a->ifa_addr).address;
        if (!address)
            continue;
        auto it = std::find_if(out.begin(), out.end(), [&](const Interface& i) { return i.name == a->ifa_name; });
        if (it == out.end()) {
            out.push_back({a->ifa_name, int(::if_nametoindex(a->ifa_name)), {}});
            it = out.end() - 1;
        }
        int bits = 0;
        if (a->ifa_netmask) {
            const auto* mask = a->ifa_addr->sa_family == AF_INET
                                   ? reinterpret_cast<const std::uint8_t*>(
                                         &reinterpret_cast<const sockaddr_in*>(a->ifa_netmask)->sin_addr)
                                   : reinterpret_cast<const std::uint8_t*>(
                                         &reinterpret_cast<const sockaddr_in6*>(a->ifa_netmask)->sin6_addr);
            while (bits < address.bits() && (mask[bits / 8] >> (7 - bits % 8) & 1))
                ++bits;
        }
        it->addresses.emplace_back(address, bits);
    }
    ::freeifaddrs(list);
    return out;
}

struct NetworkMonitor::State {
    IoLoop& loop;
    std::function<void()> changed;
    std::chrono::milliseconds settle;
    int fd = -1;
    std::uint64_t timer = 0;
    std::unique_ptr<FdWatcher> watcher;
};

NetworkMonitor::NetworkMonitor(IoLoop& loop, std::function<void()> changed, std::chrono::milliseconds settle)
    : state_(new State{loop, std::move(changed), settle, -1, 0, nullptr}) {
    State& s = *state_;
    s.fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    address.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE |
                        RTMGRP_IPV4_RULE | 1u << (RTNLGRP_IPV6_RULE - 1);
    if (s.fd < 0 || ::bind(s.fd, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0)
        return;
    s.watcher = std::make_unique<FdWatcher>(loop, s.fd);
    s.watcher->start(FdWatcher::Readable, [weak = std::weak_ptr<State>(state_)](std::uint32_t) {
        const auto self = weak.lock();
        if (!self)
            return;
        std::uint8_t ignored[8192];
        while (::recv(self->fd, ignored, sizeof ignored, 0) > 0 || errno == ENOBUFS)
            errno = 0;
        if (self->timer)
            return;
        self->timer = self->loop.addTimer(self->settle, [weak] {
            if (const auto later = weak.lock()) {
                later->timer = 0;
                later->changed();
            }
        });
    });
}

NetworkMonitor::~NetworkMonitor() {
    state_->watcher.reset();
    if (state_->timer)
        state_->loop.cancelTimer(state_->timer);
    if (state_->fd >= 0)
        ::close(state_->fd);
}

} // namespace net
