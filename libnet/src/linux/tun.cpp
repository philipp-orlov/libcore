// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "net/tun.hpp"

#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

namespace net {

namespace {

// linux/virtio_net.h, which newer kernels' headers do not let a C++ program include.
struct virtio_net_hdr {
    std::uint8_t flags, gso_type;
    std::uint16_t hdr_len, gso_size, csum_start, csum_offset;
};
static_assert(sizeof(virtio_net_hdr) == 10);
constexpr std::uint8_t kNeedsChecksum = 1;
constexpr std::uint8_t kGsoNone = 0, kGsoTcp4 = 1, kGsoTcp6 = 4;

constexpr std::uint8_t kTcp = 6;
constexpr std::uint8_t kFin = 0x01, kPsh = 0x08, kAck = 0x10, kCwr = 0x80;
constexpr std::size_t kMaxPacket = 65535;
constexpr std::size_t kStreams = 8;   ///< TCP streams joined at one time
constexpr std::size_t kMaxJoined = 64; ///< packets joined into one

std::uint16_t load16(const std::uint8_t* p) noexcept { return std::uint16_t(p[0] << 8 | p[1]); }
std::uint32_t load32(const std::uint8_t* p) noexcept { return std::uint32_t(load16(p)) << 16 | load16(p + 2); }
void store16(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = std::uint8_t(v >> 8);
    p[1] = std::uint8_t(v);
}
void store32(std::uint8_t* p, std::uint32_t v) noexcept {
    store16(p, v >> 16);
    store16(p + 2, v);
}
void storeSum(std::uint8_t* p, std::uint16_t folded) noexcept { std::memcpy(p, &folded, 2); }

void ip4Checksum(std::uint8_t* ip) noexcept {
    const std::size_t size = std::size_t(ip[0] & 15) * 4;
    ip[10] = ip[11] = 0;
    storeSum(ip + 10, std::uint16_t(~checksumFold(checksumAdd(ip, size))));
}

} // namespace

std::uint64_t checksumAdd(const void* data, std::size_t size, std::uint64_t sum) noexcept {
    const auto* p = static_cast<const std::uint8_t*>(data);
    // 32-bit words into a 64-bit sum: no carry is lost below 16 GiB, and the compiler makes vector code of the loop.
    std::size_t words = size / 4;
    std::uint64_t total = 0;
    for (std::size_t i = 0; i < words; ++i) {
        std::uint32_t w;
        std::memcpy(&w, p + 4 * i, 4);
        total += w;
    }
    p += 4 * words;
    size -= 4 * words;
    if (size) {
        std::uint32_t w = 0;
        std::memcpy(&w, p, size);
        total += w;
    }
    sum += total;
    return sum < total ? sum + 1 : sum;
}

std::uint16_t checksumFold(std::uint64_t sum) noexcept {
    sum = (sum & 0xffffffffu) + (sum >> 32);
    sum = (sum & 0xffffffffu) + (sum >> 32);
    std::uint32_t s = std::uint32_t(sum);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return std::uint16_t(s);
}

std::uint64_t checksumPseudoHeader(const std::uint8_t* ip, std::uint8_t protocol, std::size_t size) noexcept {
    const bool v4 = ip[0] >> 4 == 4;
    std::uint8_t tail[8] = {};
    store32(tail, std::uint32_t(size));
    tail[7] = protocol;
    return checksumAdd(tail, 8, v4 ? checksumAdd(ip + 12, 8) : checksumAdd(ip + 8, 32));
}

struct Tun::Impl {
    /// Packets of one TCP stream that go to the system as one.
    struct Stream {
        std::uint8_t* first = nullptr; ///< null: free
        std::size_t ipHeader, headers; ///< the size of the IP header, and of both
        std::size_t segment;           ///< the payload of the first packet
        std::size_t payload;           ///< of all
        std::uint32_t next;            ///< the sequence number that continues the stream
        std::size_t parts;
        bool closed;                   ///< nothing may follow: a short packet or a push
        iovec vectors[kMaxJoined + 1];
    };

    int fd = -1, error = 0;
    std::string name;
    bool offload = false;
    Stats stats;
    std::unique_ptr<std::uint8_t[]> memory{new std::uint8_t[sizeof(virtio_net_hdr) + kMaxPacket + 1]};
    Stream streams[kStreams];

    void writeOne(std::uint8_t* packet, std::size_t size) noexcept {
        virtio_net_hdr header{};
        iovec v[2] = {{&header, sizeof header}, {packet, size}};
        const bool ok = offload ? ::writev(fd, v, 2) >= 0 : ::write(fd, packet, size) >= 0;
        ++stats.callsOut;
        ++(ok ? stats.packetsOut : stats.dropped);
    }

    void emit(Stream& s) noexcept {
        std::uint8_t* ip = s.first;
        s.first = nullptr;
        if (s.parts == 1)
            return writeOne(ip, s.headers + s.payload);
        std::uint8_t* tcp = ip + s.ipHeader;
        const std::size_t transport = s.headers - s.ipHeader + s.payload;
        virtio_net_hdr header{};
        header.flags = kNeedsChecksum;
        header.hdr_len = std::uint16_t(s.headers);
        header.gso_size = std::uint16_t(s.segment);
        header.csum_start = std::uint16_t(s.ipHeader);
        header.csum_offset = 16;
        if (ip[0] >> 4 == 4) {
            header.gso_type = kGsoTcp4;
            store16(ip + 2, std::uint32_t(s.headers + s.payload));
            ip4Checksum(ip);
        } else {
            header.gso_type = kGsoTcp6;
            store16(ip + 4, std::uint32_t(s.headers - 40 + s.payload));
        }
        // The kernel completes the checksum: the field holds the sum of the pseudo header.
        storeSum(tcp + 16, checksumFold(checksumPseudoHeader(ip, kTcp, transport)));
        s.vectors[0] = {&header, sizeof header};
        ++stats.callsOut;
        if (::writev(fd, s.vectors, int(s.parts + 1)) >= 0)
            stats.packetsOut += s.parts;
        else
            stats.dropped += s.parts;
    }
};

Tun::Tun() = default;
Tun::~Tun() { close(); }

int Tun::open(const Options& options) {
    close();
    if (options.name.size() >= IFNAMSIZ)
        return EINVAL;
    auto impl = std::make_unique<Impl>();
    impl->fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (impl->fd < 0)
        return errno;
    ifreq request{};
    std::memcpy(request.ifr_name, options.name.data(), options.name.size());
    request.ifr_flags = short(IFF_TUN | IFF_NO_PI | (options.offload ? IFF_VNET_HDR : 0));
    if (::ioctl(impl->fd, TUNSETIFF, &request) != 0) {
        const int error = errno;
        ::close(impl->fd);
        return error;
    }
    impl->offload = options.offload;
    if (options.offload)
        ::ioctl(impl->fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
    impl->name = request.ifr_name;
    impl_ = std::move(impl);
    return 0;
}

void Tun::close() {
    if (impl_)
        ::close(impl_->fd);
    impl_.reset();
}

int Tun::fd() const noexcept { return impl_ ? impl_->fd : -1; }
const std::string& Tun::name() const noexcept {
    static const std::string kNone;
    return impl_ ? impl_->name : kNone;
}
int Tun::error() const noexcept { return impl_ ? impl_->error : 0; }

const Tun::Stats& Tun::stats() const noexcept {
    static const Stats kNone;
    return impl_ ? impl_->stats : kNone;
}

bool Tun::read(Handler handler, void* context) {
    if (!impl_)
        return false;
    Impl& t = *impl_;
    const std::size_t extra = t.offload ? sizeof(virtio_net_hdr) : 0;
    const ssize_t n = ::read(t.fd, t.memory.get(), extra + kMaxPacket + 1);
    ++t.stats.callsIn;
    if (n < 0) {
        if (errno != EINTR && errno != EAGAIN)
            t.error = errno;
        return errno == EINTR;
    }
    if (std::size_t(n) < extra + 20)
        return true;
    std::uint8_t* ip = t.memory.get() + extra;
    const std::size_t size = std::size_t(n) - extra;
    virtio_net_hdr header{};
    std::memcpy(&header, t.memory.get(), extra);
    const std::size_t start = header.csum_start;

    if (header.gso_type == kGsoNone) {
        if (header.flags & kNeedsChecksum) {
            const std::size_t field = start + header.csum_offset;
            if (field + 2 > size)
                return true;
            // The field already holds the sum of the pseudo header.
            std::uint16_t sum = std::uint16_t(~checksumFold(checksumAdd(ip + start, size - start)));
            if (sum == 0 && header.csum_offset == 6)
                sum = 0xffff; // UDP: zero means there is none
            storeSum(ip + field, sum);
        }
        ++t.stats.packetsIn;
        handler(context, ip, size);
        return true;
    }

    const bool v4 = ip[0] >> 4 == 4;
    if (start < 20 || start + 20 > size || header.gso_size == 0)
        return true;
    const std::size_t headers = start + std::size_t(ip[start + 12] >> 4) * 4;
    if (headers < start + 20 || headers > size || headers > 256)
        return true;
    std::uint8_t saved[256];
    std::memcpy(saved, ip, headers);
    const std::uint32_t sequence = load32(saved + start + 4);
    const std::uint16_t id = load16(saved + 4);
    const std::uint8_t flags = saved[start + 13];
    std::uint8_t* const payload = ip + headers;
    const std::size_t total = size - headers;
    // Each packet gets its headers in front of its payload, over the end of the packet before it, which has gone by then.
    for (std::size_t at = 0, index = 0; at < total || index == 0; at += header.gso_size, ++index) {
        const std::size_t length = std::min<std::size_t>(header.gso_size, total - at);
        const bool last = at + length == total;
        std::uint8_t* packet = payload + at - headers;
        std::memcpy(packet, saved, headers);
        if (v4) {
            store16(packet + 2, std::uint32_t(headers + length));
            store16(packet + 4, std::uint32_t(id + index));
            ip4Checksum(packet);
        } else {
            store16(packet + 4, std::uint32_t(headers - 40 + length));
        }
        std::uint8_t* tcp = packet + start;
        store32(tcp + 4, std::uint32_t(sequence + at));
        tcp[13] = std::uint8_t(flags & ~(last ? 0 : kFin | kPsh) & ~(index ? kCwr : 0));
        tcp[16] = tcp[17] = 0;
        const std::size_t transport = headers - start + length;
        storeSum(tcp + 16, std::uint16_t(~checksumFold(
                               checksumAdd(tcp, transport, checksumPseudoHeader(packet, kTcp, transport)))));
        ++t.stats.packetsIn;
        handler(context, packet, headers + length);
    }
    return true;
}

void Tun::write(std::uint8_t* packet, std::size_t size) noexcept {
    if (!impl_ || size < 20)
        return;
    Impl& t = *impl_;
    const int version = packet[0] >> 4;
    const std::size_t ipHeader = version == 4 ? 20 : 40;
    // Only plain headers are joined: IPv4 without options and fragments, IPv6 without extensions.
    const bool tcp = t.offload && size >= ipHeader + 20 &&
                     (version == 4 ? packet[0] == 0x45 && packet[9] == kTcp && (load16(packet + 6) & 0x3fff) == 0 &&
                                         load16(packet + 2) == size
                                   : version == 6 && packet[6] == kTcp && std::size_t(load16(packet + 4)) + 40 == size);
    if (!tcp)
        return t.writeOne(packet, size);
    const std::uint8_t* segment = packet + ipHeader;
    const std::size_t headers = ipHeader + std::size_t(segment[12] >> 4) * 4;
    const std::size_t addresses = version == 4 ? 12 : 8, addressBytes = version == 4 ? 8 : 32;

    Impl::Stream* mine = nullptr;
    Impl::Stream* free = nullptr;
    for (Impl::Stream& s : t.streams) {
        if (!s.first)
            free = &s;
        else if (s.first[0] >> 4 == version && std::memcmp(s.first + addresses, packet + addresses, addressBytes) == 0 &&
                 std::memcmp(s.first + ipHeader, segment, 4) == 0)
            mine = &s;
    }
    const bool plain = headers >= ipHeader + 20 && size > headers && (segment[13] & ~kPsh) == kAck &&
                       checksumFold(checksumAdd(segment, size - ipHeader,
                                                checksumPseudoHeader(packet, kTcp, size - ipHeader))) == 0xffff;
    if (!plain) {
        if (mine)
            t.emit(*mine); // keep the order of the stream
        return t.writeOne(packet, size);
    }
    const std::size_t payload = size - headers;
    const std::uint32_t sequence = load32(segment + 4);
    if (mine) {
        Impl::Stream& s = *mine;
        const std::uint8_t* first = s.first + ipHeader;
        const bool sameHeaders = headers == s.headers && std::memcmp(first + 8, segment + 8, 4) == 0 &&
                                 std::memcmp(first + 20, segment + 20, headers - ipHeader - 20) == 0 &&
                                 (version == 4 ? s.first[1] == packet[1] && s.first[8] == packet[8] && s.first[6] == packet[6]
                                               : std::memcmp(s.first, packet, 4) == 0 && s.first[7] == packet[7]);
        if (!s.closed && sameHeaders && sequence == s.next && payload <= s.segment && s.parts < kMaxJoined &&
            s.headers + s.payload + payload <= kMaxPacket) {
            s.vectors[++s.parts] = {packet + headers, payload};
            s.payload += payload;
            s.next += std::uint32_t(payload);
            s.closed = payload < s.segment || (segment[13] & kPsh);
            s.first[ipHeader + 13] |= segment[13] & kPsh;
            return;
        }
        t.emit(s);
        free = &s;
    }
    if (!free) {
        t.emit(t.streams[0]);
        free = &t.streams[0];
    }
    free->first = packet;
    free->ipHeader = ipHeader;
    free->headers = headers;
    free->segment = free->payload = payload;
    free->next = sequence + std::uint32_t(payload);
    free->parts = 1;
    free->closed = (segment[13] & kPsh) != 0;
    free->vectors[1] = {packet, size};
}

void Tun::flush() noexcept {
    if (!impl_)
        return;
    for (Impl::Stream& s : impl_->streams)
        if (s.first)
            impl_->emit(s);
}

} // namespace net
