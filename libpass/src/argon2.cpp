// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Argon2 version 1.3, RFC 9106, after its reference implementation's structure: 1 KiB blocks of 128 words, lanes
// filled slice by slice (one thread), the compression G built on BLAKE2b's round with BlaMka's multiplication.
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

#include "pass/pass.hpp"
#include "pass_internal.hpp"

namespace pass {

namespace {

using detail::Blake2b;
using detail::load64;
using detail::store32;
using detail::store64;

constexpr std::uint32_t kVersion = 0x13;
constexpr std::uint32_t kSyncPoints = 4;
constexpr std::size_t kBlockWords = 128;
constexpr std::size_t kBlockBytes = 1024;

struct Block
{
    std::uint64_t v[kBlockWords];
};

inline std::uint64_t rotr(std::uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }
inline std::uint64_t blaMka(std::uint64_t x, std::uint64_t y)
{
    return x + y + 2 * (x & 0xFFFFFFFFULL) * (y & 0xFFFFFFFFULL);
}
inline void gb(std::uint64_t& a, std::uint64_t& b, std::uint64_t& c, std::uint64_t& d)
{
    a = blaMka(a, b);
    d = rotr(d ^ a, 32);
    c = blaMka(c, d);
    b = rotr(b ^ c, 24);
    a = blaMka(a, b);
    d = rotr(d ^ a, 16);
    c = blaMka(c, d);
    b = rotr(b ^ c, 63);
}
inline void round(std::uint64_t* v, const int (&i)[16])
{
    gb(v[i[0]], v[i[4]], v[i[8]], v[i[12]]);
    gb(v[i[1]], v[i[5]], v[i[9]], v[i[13]]);
    gb(v[i[2]], v[i[6]], v[i[10]], v[i[14]]);
    gb(v[i[3]], v[i[7]], v[i[11]], v[i[15]]);
    gb(v[i[0]], v[i[5]], v[i[10]], v[i[15]]);
    gb(v[i[1]], v[i[6]], v[i[11]], v[i[12]]);
    gb(v[i[2]], v[i[7]], v[i[8]], v[i[13]]);
    gb(v[i[3]], v[i[4]], v[i[9]], v[i[14]]);
}

/// next = G(prev, ref), or next ^= G(prev, ref) when `withXor` (the passes after the first).
void fillBlock(const Block& prev, const Block& ref, Block& next, bool withXor)
{
    Block r, tmp;
    for (std::size_t i = 0; i < kBlockWords; ++i)
        r.v[i] = prev.v[i] ^ ref.v[i];
    tmp = r;
    if (withXor)
        for (std::size_t i = 0; i < kBlockWords; ++i)
            tmp.v[i] ^= next.v[i];
    for (int row = 0; row < 8; ++row) {
        int idx[16];
        for (int k = 0; k < 16; ++k)
            idx[k] = 16 * row + k;
        round(r.v, idx);
    }
    for (int col = 0; col < 8; ++col) {
        int idx[16];
        for (int k = 0; k < 8; ++k) {
            idx[2 * k] = 2 * col + 16 * k;
            idx[2 * k + 1] = 2 * col + 16 * k + 1;
        }
        round(r.v, idx);
    }
    for (std::size_t i = 0; i < kBlockWords; ++i)
        next.v[i] = tmp.v[i] ^ r.v[i];
}

/// H' of RFC 9106 section 3.3: `outLength` bytes from `input`.
void hashLong(std::uint8_t* out, std::size_t outLength, const std::uint8_t* input, std::size_t inputLength)
{
    Blake2b b;
    if (outLength <= 64) {
        b.init(outLength);
        b.update32(std::uint32_t(outLength));
        b.update(input, inputLength);
        b.final(out);
        return;
    }
    std::uint8_t v[64];
    b.init(64);
    b.update32(std::uint32_t(outLength));
    b.update(input, inputLength);
    b.final(v);
    std::memcpy(out, v, 32);
    std::size_t at = 32;
    std::size_t remaining = outLength - 32;
    while (remaining > 64) {
        b.init(64);
        b.update(v, 64);
        b.final(v);
        std::memcpy(out + at, v, 32);
        at += 32;
        remaining -= 32;
    }
    b.init(remaining);
    b.update(v, 64);
    b.final(out + at);
}

void blockFromBytes(Block& b, const std::uint8_t* bytes)
{
    for (std::size_t i = 0; i < kBlockWords; ++i)
        b.v[i] = load64(bytes + 8 * i);
}

}  // namespace

std::string argon2(std::string_view password, std::string_view salt, const Argon2Params& params, std::string_view secret,
                   std::string_view associated)
{
    const std::uint32_t lanes = params.lanes;
    if (lanes < 1 || lanes > 0xFFFFFF || params.passes < 1 || params.tagLength < 4 || salt.size() < 8 ||
        params.memoryKiB < 8 * lanes)
        throw std::invalid_argument("argon2: parameters out of range");
    // H0.
    std::uint8_t h0[64 + 8];
    {
        Blake2b b;
        b.init(64);
        b.update32(lanes);
        b.update32(params.tagLength);
        b.update32(params.memoryKiB);
        b.update32(params.passes);
        b.update32(kVersion);
        b.update32(std::uint32_t(params.type));
        for (std::string_view part : {password, salt, secret, associated}) {
            b.update32(std::uint32_t(part.size()));
            b.update(part.data(), part.size());
        }
        b.final(h0);
    }
    const std::uint32_t segment = params.memoryKiB / (kSyncPoints * lanes);
    const std::uint32_t laneLength = segment * kSyncPoints;
    const std::uint32_t blocks = laneLength * lanes;
    std::unique_ptr<Block[]> memory(new Block[blocks]);
    std::uint8_t bytes[kBlockBytes];
    for (std::uint32_t l = 0; l < lanes; ++l) {
        for (std::uint32_t k = 0; k < 2; ++k) {
            store32(h0 + 64, k);
            store32(h0 + 68, l);
            hashLong(bytes, kBlockBytes, h0, sizeof h0);
            blockFromBytes(memory[l * laneLength + k], bytes);
        }
    }
    const Block zero{};
    for (std::uint32_t pass = 0; pass < params.passes; ++pass) {
        for (std::uint32_t slice = 0; slice < kSyncPoints; ++slice) {
            for (std::uint32_t lane = 0; lane < lanes; ++lane) {
                const bool independent = params.type == Argon2Type::I ||
                                         (params.type == Argon2Type::Id && pass == 0 && slice < kSyncPoints / 2);
                Block input{}, address{};
                auto nextAddresses = [&] {
                    ++input.v[6];
                    fillBlock(zero, input, address, false);
                    fillBlock(zero, address, address, false);
                };
                if (independent) {
                    input.v[0] = pass;
                    input.v[1] = lane;
                    input.v[2] = slice;
                    input.v[3] = blocks;
                    input.v[4] = params.passes;
                    input.v[5] = std::uint64_t(params.type);
                }
                std::uint32_t start = 0;
                if (pass == 0 && slice == 0) {
                    start = 2;
                    if (independent)
                        nextAddresses();
                }
                std::uint32_t current = lane * laneLength + slice * segment + start;
                std::uint32_t previous = current % laneLength == 0 ? current + laneLength - 1 : current - 1;
                for (std::uint32_t i = start; i < segment; ++i, ++current, ++previous) {
                    if (current % laneLength == 1)
                        previous = current - 1;
                    std::uint64_t pseudo;
                    if (independent) {
                        if (i % kBlockWords == 0)
                            nextAddresses();
                        pseudo = address.v[i % kBlockWords];
                    } else {
                        pseudo = memory[previous].v[0];
                    }
                    std::uint32_t refLane = std::uint32_t((pseudo >> 32) % lanes);
                    if (pass == 0 && slice == 0)
                        refLane = lane;
                    const bool sameLane = refLane == lane;
                    std::uint64_t area;
                    if (pass == 0) {
                        if (slice == 0)
                            area = i - 1;
                        else if (sameLane)
                            area = std::uint64_t(slice) * segment + i - 1;
                        else
                            area = std::uint64_t(slice) * segment + (i == 0 ? std::uint64_t(-1) : 0);
                    } else {
                        if (sameLane)
                            area = laneLength - segment + i - 1;
                        else
                            area = laneLength - segment + (i == 0 ? std::uint64_t(-1) : 0);
                    }
                    std::uint64_t rel = pseudo & 0xFFFFFFFFULL;
                    rel = (rel * rel) >> 32;
                    rel = area - 1 - ((area * rel) >> 32);
                    const std::uint64_t startPos = pass == 0 ? 0 : (slice == kSyncPoints - 1 ? 0 : std::uint64_t(slice + 1) * segment);
                    const std::uint32_t refIndex = std::uint32_t((startPos + rel) % laneLength);
                    fillBlock(memory[previous], memory[std::size_t(refLane) * laneLength + refIndex], memory[current], pass != 0);
                }
            }
        }
    }
    Block final = memory[laneLength - 1];
    for (std::uint32_t l = 1; l < lanes; ++l)
        for (std::size_t i = 0; i < kBlockWords; ++i)
            final.v[i] ^= memory[std::size_t(l) * laneLength + laneLength - 1].v[i];
    for (std::size_t i = 0; i < kBlockWords; ++i)
        store64(bytes + 8 * i, final.v[i]);
    std::string tag(params.tagLength, '\0');
    hashLong(reinterpret_cast<std::uint8_t*>(&tag[0]), tag.size(), bytes, kBlockBytes);
    // The memory held what the password became: it is cleared before it goes back.
    std::memset(static_cast<void*>(memory.get()), 0, std::size_t(blocks) * sizeof(Block));
    return tag;
}

namespace {

const char* typeName(Argon2Type t) { return t == Argon2Type::D ? "argon2d" : t == Argon2Type::I ? "argon2i" : "argon2id"; }

}  // namespace

std::string argon2Encoded(std::string_view password, std::string_view salt, const Argon2Params& params)
{
    const std::string tag = argon2(password, salt, params);
    std::string out = "$";
    out += typeName(params.type);
    out += "$v=19$m=" + std::to_string(params.memoryKiB) + ",t=" + std::to_string(params.passes) +
           ",p=" + std::to_string(params.lanes) + "$";
    out += detail::base64NoPad(salt);
    out += '$';
    out += detail::base64NoPad(tag);
    return out;
}

bool argon2Verify(std::string_view password, std::string_view encoded)
{
    Argon2Params p;
    std::string_view rest = encoded;
    auto take = [&](std::string_view prefix) {
        if (rest.substr(0, prefix.size()) != prefix)
            return false;
        rest.remove_prefix(prefix.size());
        return true;
    };
    if (take("$argon2id$"))
        p.type = Argon2Type::Id;
    else if (take("$argon2i$"))
        p.type = Argon2Type::I;
    else if (take("$argon2d$"))
        p.type = Argon2Type::D;
    else
        return false;
    if (!take("v=19$"))
        return false;  // version 1.0 hashes are not read
    auto number = [&](std::uint32_t& out) {
        std::uint64_t v = 0;
        std::size_t n = 0;
        while (n < rest.size() && rest[n] >= '0' && rest[n] <= '9' && n < 10)
            v = v * 10 + std::uint64_t(rest[n++] - '0');
        if (n == 0 || v > 0xFFFFFFFFULL)
            return false;
        out = std::uint32_t(v);
        rest.remove_prefix(n);
        return true;
    };
    if (!take("m=") || !number(p.memoryKiB) || !take(",t=") || !number(p.passes) || !take(",p=") || !number(p.lanes) || !take("$"))
        return false;
    const std::size_t dollar = rest.find('$');
    if (dollar == std::string_view::npos)
        return false;
    std::string salt, tag;
    if (!detail::unbase64NoPad(rest.substr(0, dollar), salt) || !detail::unbase64NoPad(rest.substr(dollar + 1), tag) || tag.size() < 4)
        return false;
    p.tagLength = std::uint32_t(tag.size());
    // A hash that asks for more than 4 GiB is refused rather than tried.
    if (p.memoryKiB > (std::uint32_t(4) << 20))
        return false;
    try {
        return constantTimeEqual(argon2(password, salt, p), tag);
    } catch (const std::invalid_argument&) {
        return false;
    }
}

namespace detail {

std::string base64NoPad(std::string_view bytes)
{
    static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    std::size_t i = 0;
    for (; i + 3 <= bytes.size(); i += 3) {
        const std::uint32_t v = (std::uint32_t(std::uint8_t(bytes[i])) << 16) | (std::uint32_t(std::uint8_t(bytes[i + 1])) << 8) |
                                std::uint8_t(bytes[i + 2]);
        out += kAlphabet[v >> 18];
        out += kAlphabet[(v >> 12) & 63];
        out += kAlphabet[(v >> 6) & 63];
        out += kAlphabet[v & 63];
    }
    if (i + 1 == bytes.size()) {
        const std::uint32_t v = std::uint32_t(std::uint8_t(bytes[i])) << 16;
        out += kAlphabet[v >> 18];
        out += kAlphabet[(v >> 12) & 63];
    } else if (i + 2 == bytes.size()) {
        const std::uint32_t v = (std::uint32_t(std::uint8_t(bytes[i])) << 16) | (std::uint32_t(std::uint8_t(bytes[i + 1])) << 8);
        out += kAlphabet[v >> 18];
        out += kAlphabet[(v >> 12) & 63];
        out += kAlphabet[(v >> 6) & 63];
    }
    return out;
}

bool unbase64NoPad(std::string_view text, std::string& out)
{
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z')
            return c - 'A';
        if (c >= 'a' && c <= 'z')
            return c - 'a' + 26;
        if (c >= '0' && c <= '9')
            return c - '0' + 52;
        if (c == '+')
            return 62;
        if (c == '/')
            return 63;
        return -1;
    };
    if (text.size() % 4 == 1)
        return false;
    out.clear();
    std::uint32_t acc = 0;
    int bits = 0;
    for (char c : text) {
        const int v = value(c);
        if (v < 0)
            return false;
        acc = (acc << 6) | std::uint32_t(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += char((acc >> bits) & 0xFF);
        }
    }
    return true;
}

}  // namespace detail

}  // namespace pass
