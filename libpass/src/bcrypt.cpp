// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// bcrypt, after OpenBSD's: the expensive key schedule of Blowfish (EksBlowfish), 2^cost rounds of it, then
// "OrpheanBeholderScryDoubt" encrypted 64 times; bcrypt's own base64.
#include <cstring>
#include <stdexcept>

#include "hash/digests.hpp"
#include "pass/pass.hpp"

namespace pass {

namespace {

#include "blowfish_tables.inc"

const char kCode[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

struct Blowfish
{
    std::uint32_t p[18];
    std::uint32_t s[4][256];

    std::uint32_t f(std::uint32_t x) const
    {
        return ((s[0][x >> 24] + s[1][(x >> 16) & 0xFF]) ^ s[2][(x >> 8) & 0xFF]) + s[3][x & 0xFF];
    }
    void encipher(std::uint32_t& left, std::uint32_t& right) const
    {
        std::uint32_t l = left, r = right;
        for (int i = 0; i < 16; i += 2) {
            l ^= p[i];
            r ^= f(l);
            r ^= p[i + 1];
            l ^= f(r);
        }
        l ^= p[16];
        r ^= p[17];
        left = r;
        right = l;
    }
};

/// The next 4 bytes of `data`, read round and round, big-endian.
std::uint32_t streamWord(const std::uint8_t* data, std::size_t size, std::size_t& at)
{
    std::uint32_t w = 0;
    for (int i = 0; i < 4; ++i) {
        if (at >= size)
            at = 0;
        w = (w << 8) | data[at++];
    }
    return w;
}

void expandState(Blowfish& bf, const std::uint8_t* salt, std::size_t saltSize, const std::uint8_t* key, std::size_t keySize)
{
    std::size_t k = 0;
    for (std::uint32_t& w : bf.p)
        w ^= streamWord(key, keySize, k);
    std::size_t at = 0;
    std::uint32_t l = 0, r = 0;
    auto mix = [&] {
        if (saltSize) {
            l ^= streamWord(salt, saltSize, at);
            r ^= streamWord(salt, saltSize, at);
        }
        bf.encipher(l, r);
    };
    for (int i = 0; i < 18; i += 2) {
        mix();
        bf.p[i] = l;
        bf.p[i + 1] = r;
    }
    for (auto& box : bf.s)
        for (int i = 0; i < 256; i += 2) {
            mix();
            box[i] = l;
            box[i + 1] = r;
        }
}

std::string encode(const std::uint8_t* p, std::size_t size)
{
    std::string out;
    const std::uint8_t* end = p + size;
    while (p < end) {
        std::uint32_t c1 = *p++;
        out += kCode[c1 >> 2];
        c1 = (c1 & 0x03) << 4;
        if (p >= end) {
            out += kCode[c1];
            break;
        }
        std::uint32_t c2 = *p++;
        c1 |= (c2 >> 4) & 0x0F;
        out += kCode[c1];
        c1 = (c2 & 0x0F) << 2;
        if (p >= end) {
            out += kCode[c1];
            break;
        }
        c2 = *p++;
        c1 |= (c2 >> 6) & 0x03;
        out += kCode[c1];
        out += kCode[c2 & 0x3F];
    }
    return out;
}

bool decode(std::string_view text, std::uint8_t* out, std::size_t size)
{
    auto value = [](char c) -> int {
        const char* at = std::strchr(kCode, c);
        return c && at ? int(at - kCode) : -1;
    };
    std::size_t i = 0, o = 0;
    while (o < size) {
        if (i + 1 >= text.size())
            return false;
        const int c1 = value(text[i]), c2 = value(text[i + 1]);
        if (c1 < 0 || c2 < 0)
            return false;
        out[o++] = std::uint8_t((c1 << 2) | ((c2 & 0x30) >> 4));
        if (o >= size)
            break;
        if (i + 2 >= text.size())
            return false;
        const int c3 = value(text[i + 2]);
        if (c3 < 0)
            return false;
        out[o++] = std::uint8_t(((c2 & 0x0F) << 4) | ((c3 & 0x3C) >> 2));
        if (o >= size)
            break;
        if (i + 3 >= text.size())
            return false;
        const int c4 = value(text[i + 3]);
        if (c4 < 0)
            return false;
        out[o++] = std::uint8_t(((c3 & 0x03) << 6) | c4);
        i += 4;
    }
    return true;
}

std::string hashWith(std::string_view password, unsigned cost, const std::uint8_t* salt, char minor)
{
    if (cost < 4 || cost > 31)
        throw std::invalid_argument("bcrypt: cost 4 to 31");
    // As C's strlen sees the password, capped at 72 bytes, with its NUL after it.
    std::size_t length = password.find('\0');
    if (length == std::string_view::npos)
        length = password.size();
    if (length > 72)
        length = 72;
    std::uint8_t key[73];
    std::memcpy(key, password.data(), length);
    key[length] = 0;
    const std::size_t keySize = length + 1;

    Blowfish bf;
    std::memcpy(bf.p, kInitP, sizeof bf.p);
    std::memcpy(bf.s, kInitS, sizeof bf.s);
    expandState(bf, salt, 16, key, keySize);
    const std::uint64_t rounds = std::uint64_t(1) << cost;
    for (std::uint64_t i = 0; i < rounds; ++i) {
        expandState(bf, nullptr, 0, key, keySize);
        expandState(bf, nullptr, 0, salt, 16);
    }
    std::uint32_t text[6];
    const char* magic = "OrpheanBeholderScryDoubt";
    std::size_t at = 0;
    for (std::uint32_t& w : text)
        w = streamWord(reinterpret_cast<const std::uint8_t*>(magic), 24, at);
    for (int n = 0; n < 64; ++n)
        for (int i = 0; i < 6; i += 2)
            bf.encipher(text[i], text[i + 1]);
    std::uint8_t out[24];
    for (int i = 0; i < 6; ++i)
        for (int b = 0; b < 4; ++b)
            out[4 * i + b] = std::uint8_t(text[i] >> (24 - 8 * b));
    std::memset(key, 0, sizeof key);
    std::memset(&bf, 0, sizeof bf);
    char head[8];
    std::snprintf(head, sizeof head, "$2%c$%02u$", minor, cost);
    return head + encode(salt, 16) + encode(out, 23);
}

/// The hash step of bcrypt_pbkdf: the bcrypt schedule with 64 rounds on two SHA-512 digests, then
/// "OxychromaticBlowfishSwatDynamite" encrypted 64 times. `out` gets 32 bytes, each word with its low byte first.
void pbkdfHash(const std::uint8_t* passDigest, const std::uint8_t* saltDigest, std::uint8_t* out)
{
    Blowfish bf;
    std::memcpy(bf.p, kInitP, sizeof bf.p);
    std::memcpy(bf.s, kInitS, sizeof bf.s);
    expandState(bf, saltDigest, 64, passDigest, 64);
    for (int i = 0; i < 64; ++i) {
        expandState(bf, nullptr, 0, saltDigest, 64);
        expandState(bf, nullptr, 0, passDigest, 64);
    }
    std::uint32_t text[8];
    const char* magic = "OxychromaticBlowfishSwatDynamite";
    std::size_t at = 0;
    for (std::uint32_t& w : text)
        w = streamWord(reinterpret_cast<const std::uint8_t*>(magic), 32, at);
    for (int n = 0; n < 64; ++n)
        for (int i = 0; i < 8; i += 2)
            bf.encipher(text[i], text[i + 1]);
    for (int i = 0; i < 8; ++i)
        for (int b = 0; b < 4; ++b)
            out[4 * i + b] = std::uint8_t(text[i] >> (8 * b));
    std::memset(&bf, 0, sizeof bf);
    std::memset(text, 0, sizeof text);
}

}  // namespace

std::string bcryptPbkdf(std::string_view password, std::string_view salt, std::size_t keyLength, unsigned rounds)
{
    if (password.empty() || salt.empty() || salt.size() > (1u << 20) || keyLength == 0 || keyLength > 1024 || rounds == 0)
        throw std::invalid_argument("bcryptPbkdf: a password, a salt, 1 to 1024 key bytes and 1 round or more");
    std::uint8_t passDigest[64], saltDigest[64], block[32], sum[32];
    hash::Sha512 passHash;
    passHash.update(password.data(), password.size());
    passHash.finish(passDigest);

    // Each block of 32 bytes gives one byte to each stride of the key, so no part of the key comes from one block.
    std::string key(keyLength, '\0');
    const std::size_t stride = (keyLength + 31) / 32;
    std::size_t amount = (keyLength + stride - 1) / stride, left = keyLength;
    for (std::uint32_t count = 1; left > 0; ++count) {
        const std::uint8_t counter[4] = {std::uint8_t(count >> 24), std::uint8_t(count >> 16), std::uint8_t(count >> 8), std::uint8_t(count)};
        hash::Sha512 saltHash;
        saltHash.update(salt.data(), salt.size());
        saltHash.update(counter, 4);
        saltHash.finish(saltDigest);
        pbkdfHash(passDigest, saltDigest, block);
        std::memcpy(sum, block, sizeof sum);
        for (unsigned round = 1; round < rounds; ++round) {
            hash::Sha512 next;
            next.update(block, sizeof block);
            next.finish(saltDigest);
            pbkdfHash(passDigest, saltDigest, block);
            for (int i = 0; i < 32; ++i)
                sum[i] ^= block[i];
        }
        if (amount > left)
            amount = left;
        std::size_t i = 0;
        for (; i < amount; ++i) {
            const std::size_t at = i * stride + (count - 1);
            if (at >= keyLength)
                break;
            key[at] = char(sum[i]);
        }
        left -= i;
    }
    std::memset(passDigest, 0, sizeof passDigest);
    std::memset(saltDigest, 0, sizeof saltDigest);
    std::memset(block, 0, sizeof block);
    std::memset(sum, 0, sizeof sum);
    return key;
}

std::string bcrypt(std::string_view password, unsigned cost, std::string_view salt16)
{
    if (salt16.size() != 16)
        throw std::invalid_argument("bcrypt: the salt is 16 bytes");
    return hashWith(password, cost, reinterpret_cast<const std::uint8_t*>(salt16.data()), 'b');
}

bool bcryptVerify(std::string_view password, std::string_view encoded)
{
    if (encoded.size() != 60 || encoded[0] != '$' || encoded[1] != '2' || encoded[3] != '$' || encoded[6] != '$')
        return false;
    const char minor = encoded[2];
    if (minor != 'a' && minor != 'b' && minor != 'y')
        return false;
    if (encoded[4] < '0' || encoded[4] > '9' || encoded[5] < '0' || encoded[5] > '9')
        return false;
    const unsigned cost = unsigned((encoded[4] - '0') * 10 + (encoded[5] - '0'));
    if (cost < 4 || cost > 31)
        return false;
    std::uint8_t salt[16];
    if (!decode(encoded.substr(7, 22), salt, 16))
        return false;
    return constantTimeEqual(hashWith(password, cost, salt, minor), encoded);
}

}  // namespace pass
