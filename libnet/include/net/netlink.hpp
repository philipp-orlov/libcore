// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The network configuration of the system, through netlink and without the `ip` program: links, addresses, routes and
// policy rules. Each call returns 0 or an errno value. Linux; changes need CAP_NET_ADMIN.
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "net/address.hpp"
#include "net/io_loop.hpp"

namespace net {

class Netlink {
public:
    Netlink();
    ~Netlink();
    Netlink(const Netlink&) = delete;
    Netlink& operator=(const Netlink&) = delete;

    static constexpr std::uint32_t kMainTable = 254;

    int linkUp(int interfaceIndex, int mtu);
    int addAddress(int interfaceIndex, const IpPrefix& address);
    int removeAddress(int interfaceIndex, const IpPrefix& address);
    /// A route to `destination` through a device, in place of one that is there. Interface 0: the lookup leaves this table
    /// for those destinations and goes on with the next rule (a "throw" route).
    int setRoute(const IpPrefix& destination, int interfaceIndex, std::uint32_t table = kMainTable);
    /// The same, but one that is there stays as it is: EEXIST then, and nobody hears of a change.
    int addRoute(const IpPrefix& destination, int interfaceIndex, std::uint32_t table = kMainTable);
    int removeRoute(const IpPrefix& destination, int interfaceIndex, std::uint32_t table = kMainTable);

    /// A policy rule: packets that match look in `table`. The rule with the lowest priority number comes first.
    struct Rule {
        int family = 4;
        std::uint32_t priority = 0;
        std::uint32_t table = kMainTable;
        std::uint32_t mark = 0, markMask = 0; ///< the firewall mark to match; no mask: every packet
    };
    int addRule(const Rule& rule);
    int removeRule(const Rule& rule);

private:
    struct Request;
    int talk(Request& request);
    int fd_ = -1;
    std::uint32_t sequence_ = 0;
};

/// An interface that is up, with its addresses.
struct Interface {
    std::string name;
    int index = 0;
    std::vector<IpPrefix> addresses;
};
std::vector<Interface> listInterfaces();

/// Calls `changed` on the loop's thread some time after links, addresses, routes or policy rules changed: once for changes that come
/// close together.
class NetworkMonitor {
public:
    NetworkMonitor(IoLoop& loop, std::function<void()> changed,
                   std::chrono::milliseconds settle = std::chrono::milliseconds(500));
    ~NetworkMonitor();
    NetworkMonitor(const NetworkMonitor&) = delete;
    NetworkMonitor& operator=(const NetworkMonitor&) = delete;

private:
    struct State;
    std::shared_ptr<State> state_;
};

} // namespace net
