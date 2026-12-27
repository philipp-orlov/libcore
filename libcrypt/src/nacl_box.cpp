// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/nacl_box.hpp"

#include <cstring>

#include "crypt/chacha.hpp"
#include "crypt/random.hpp"
#include "crypt/x25519.hpp"
#include "crypt_internal.hpp"

namespace crypto {

using namespace detail;

namespace {

BASE_ALWAYS_INLINE u32 rotl(u32 x, int n) noexcept { return (x << n) | (x >> (32 - n)); }

constexpr u32 kSigma[4] = {0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u};

/// The 20 rounds of Salsa20, without the addition of the input.
void salsaRounds(u32* x) noexcept
{
    auto quarter = [x](int a, int b, int c, int d) {
        x[b] ^= rotl(x[a] + x[d], 7);
        x[c] ^= rotl(x[b] + x[a], 9);
        x[d] ^= rotl(x[c] + x[b], 13);
        x[a] ^= rotl(x[d] + x[c], 18);
    };
    for (int round = 0; round < 10; ++round) {
        quarter(0, 4, 8, 12);
        quarter(5, 9, 13, 1);
        quarter(10, 14, 2, 6);
        quarter(15, 3, 7, 11);
        quarter(0, 1, 2, 3);
        quarter(5, 6, 7, 4);
        quarter(10, 11, 8, 9);
        quarter(15, 12, 13, 14);
    }
}

void salsaState(u32* x, const u8* key, const u8* input16) noexcept
{
    x[0] = kSigma[0];
    x[5] = kSigma[1];
    x[10] = kSigma[2];
    x[15] = kSigma[3];
    for (int i = 0; i < 4; ++i) {
        x[1 + i] = loadLe32(key + 4 * i);
        x[11 + i] = loadLe32(key + 16 + 4 * i);
        x[6 + i] = loadLe32(input16 + 4 * i);
    }
}

/// HSalsa20: a 32-byte key from a key and 16 bytes.
void hsalsa20(u8* out, const u8* key, const u8* input16) noexcept
{
    u32 x[16];
    salsaState(x, key, input16);
    salsaRounds(x);
    static const int kWords[8] = {0, 5, 10, 15, 6, 7, 8, 9};
    for (int i = 0; i < 8; ++i)
        storeLe32(out + 4 * i, x[kWords[i]]);
    secureClear(x, sizeof x);
}

/// XSalsa20 for one message: the first 32 bytes of the stream are the key of Poly1305, the message starts after them.
class XSalsa20
{
public:
    XSalsa20(const u8* key, const u8* nonce24) noexcept
    {
        u8 subkey[32], input[16] = {};
        hsalsa20(subkey, key, nonce24);
        std::memcpy(input, nonce24 + 16, 8);
        salsaState(state_, subkey, input);
        secureClear(subkey, sizeof subkey);
        next();
    }
    ~XSalsa20()
    {
        secureClear(state_, sizeof state_);
        secureClear(block_, sizeof block_);
    }
    const u8* polyKey() const noexcept { return block_; }
    void crypt(u8* out, const u8* in, std::size_t size) noexcept
    {
        std::size_t at = 32;
        while (size) {
            if (at == 64) {
                next();
                at = 0;
            }
            const std::size_t n = size < 64 - at ? size : 64 - at;
            for (std::size_t i = 0; i < n; ++i)
                out[i] = u8(in[i] ^ block_[at + i]);
            at += n;
            out += n;
            in += n;
            size -= n;
        }
    }

private:
    void next() noexcept
    {
        u32 x[16];
        std::memcpy(x, state_, sizeof x);
        salsaRounds(x);
        for (int i = 0; i < 16; ++i)
            storeLe32(block_ + 4 * i, x[i] + state_[i]);
        secureClear(x, sizeof x);
        if (++state_[8] == 0)
            ++state_[9];
    }
    u32 state_[16];
    u8 block_[64];
};

}  // namespace

bool boxSharedKey(std::uint8_t* shared, const std::uint8_t* privateKey, const std::uint8_t* peerPublic) noexcept
{
    static const u8 kZeros[16] = {};
    u8 point[32];
    const bool ok = x25519(point, privateKey, peerPublic);
    hsalsa20(shared, point, kZeros);
    secureClear(point, sizeof point);
    return ok;
}

void boxSeal(std::uint8_t* out, const std::uint8_t* in, std::size_t size, const std::uint8_t* nonce24,
             const std::uint8_t* shared) noexcept
{
    XSalsa20 stream(shared, nonce24);
    Poly1305 mac(stream.polyKey());
    if (in == out + kBoxOverhead || size == 0) {
        stream.crypt(out + kBoxOverhead, in, size);
    } else {
        std::memmove(out + kBoxOverhead, in, size);
        stream.crypt(out + kBoxOverhead, out + kBoxOverhead, size);
    }
    mac.update(out + kBoxOverhead, size);
    mac.finish(out);
}

bool boxOpen(std::uint8_t* out, const std::uint8_t* sealed, std::size_t size, const std::uint8_t* nonce24,
             const std::uint8_t* shared) noexcept
{
    if (size < kBoxOverhead)
        return false;
    XSalsa20 stream(shared, nonce24);
    Poly1305 mac(stream.polyKey());
    mac.update(sealed + kBoxOverhead, size - kBoxOverhead);
    u8 tag[16];
    mac.finish(tag);
    if (!equalConstantTime(tag, sealed, sizeof tag))
        return false;
    stream.crypt(out, sealed + kBoxOverhead, size - kBoxOverhead);
    return true;
}

}  // namespace crypto
