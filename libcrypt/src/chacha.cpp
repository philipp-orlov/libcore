// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/chacha.hpp"

#include <cstring>

#include "crypt/random.hpp"
#include "chacha_x86.hpp"
#include "crypt_internal.hpp"

namespace crypto {

using namespace detail;

namespace {

inline u32 rotl(u32 x, int n) noexcept { return (x << n) | (x >> (32 - n)); }

inline void quarterRound(u32* x, int a, int b, int c, int d) noexcept
{
    x[a] += x[b];
    x[d] = rotl(x[d] ^ x[a], 16);
    x[c] += x[d];
    x[b] = rotl(x[b] ^ x[c], 12);
    x[a] += x[b];
    x[d] = rotl(x[d] ^ x[a], 8);
    x[c] += x[d];
    x[b] = rotl(x[b] ^ x[c], 7);
}

/// The key stream block of `state`.
void chachaBlock(u8* out, const u32* state) noexcept
{
    u32 x[16];
    std::memcpy(x, state, sizeof x);
    for (int round = 0; round < 10; ++round) {
        quarterRound(x, 0, 4, 8, 12);
        quarterRound(x, 1, 5, 9, 13);
        quarterRound(x, 2, 6, 10, 14);
        quarterRound(x, 3, 7, 11, 15);
        quarterRound(x, 0, 5, 10, 15);
        quarterRound(x, 1, 6, 11, 12);
        quarterRound(x, 2, 7, 8, 13);
        quarterRound(x, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; ++i)
        storeLe32(out + 4 * i, x[i] + state[i]);
    secureClear(x, sizeof x);
}

#if defined(__GNUC__)
#define CRYPT_CHACHA_WIDE 1

/// One word of the state for 4 blocks. GCC and Clang make vector instructions of the operations on this type.
typedef u32 Lanes __attribute__((vector_size(16)));
/// chachaXorWide makes kSets times 4 blocks at one time. 2 sets are the fastest on arm64 and x86-64.
constexpr int kSets = 2;
constexpr std::size_t kWideBytes = 64 * 4 * kSets;

#define CRYPT_CHACHA_STEP(a, b, c, bits)                                     \
    for (int set = 0; set < kSets; ++set) {                             \
        x[set][a] += x[set][b];                                              \
        x[set][c] ^= x[set][a];                                              \
        x[set][c] = (x[set][c] << bits) | (x[set][c] >> (32 - bits));        \
    }
#define CRYPT_CHACHA_QUARTER(a, b, c, d) \
    CRYPT_CHACHA_STEP(a, b, d, 16)       \
    CRYPT_CHACHA_STEP(c, d, b, 12)       \
    CRYPT_CHACHA_STEP(a, b, d, 8)        \
    CRYPT_CHACHA_STEP(c, d, b, 7)

/// out = in XOR the key stream of `groups` times kWideBytes, from the counter of `state`. It moves the counter.
void chachaXorWide(u8* out, const u8* in, std::size_t groups, u32* state) noexcept
{
    Lanes x[kSets][16], start[kSets][16];
    for (; groups; --groups) {
        for (int set = 0; set < kSets; ++set) {
            for (int i = 0; i < 16; ++i)
                start[set][i] = Lanes{state[i], state[i], state[i], state[i]};
            // The counter is a number of 64 bits in the words 12 and 13. It is not secret.
            for (int lane = 0; lane < 4; ++lane) {
                const u32 low = state[12] + u32(lane);
                start[set][12][lane] = low;
                start[set][13][lane] = state[13] + (low < state[12]);
            }
            state[13] += state[12] + 4 < state[12];
            state[12] += 4;
        }
        std::memcpy(x, start, sizeof x);
        for (int round = 0; round < 10; ++round) {
            CRYPT_CHACHA_QUARTER(0, 4, 8, 12)
            CRYPT_CHACHA_QUARTER(1, 5, 9, 13)
            CRYPT_CHACHA_QUARTER(2, 6, 10, 14)
            CRYPT_CHACHA_QUARTER(3, 7, 11, 15)
            CRYPT_CHACHA_QUARTER(0, 5, 10, 15)
            CRYPT_CHACHA_QUARTER(1, 6, 11, 12)
            CRYPT_CHACHA_QUARTER(2, 7, 8, 13)
            CRYPT_CHACHA_QUARTER(3, 4, 9, 14)
        }
        for (int set = 0; set < kSets; ++set) {
            for (int i = 0; i < 16; ++i) {
                const Lanes word = x[set][i] + start[set][i];
                for (int lane = 0; lane < 4; ++lane)
                    storeLe32(out + 64 * lane + 4 * i, loadLe32(in + 64 * lane + 4 * i) ^ word[lane]);
            }
            in += 256;
            out += 256;
        }
    }
    secureClear(x, sizeof x);
    secureClear(start, sizeof start);
}

#undef CRYPT_CHACHA_QUARTER
#undef CRYPT_CHACHA_STEP
#endif

void setKey(u32* state, const u8* key) noexcept
{
    state[0] = 0x61707865u;  // "expand 32-byte k"
    state[1] = 0x3320646eu;
    state[2] = 0x79622d32u;
    state[3] = 0x6b206574u;
    for (int i = 0; i < 8; ++i)
        state[4 + i] = loadLe32(key + 4 * i);
}

void storeBe64(u8* p, u64 v) noexcept
{
    for (int i = 0; i < 8; ++i)
        p[i] = u8(v >> (56 - 8 * i));
}

}  // namespace

ChaCha20::ChaCha20(const std::uint8_t* key, const std::uint8_t* nonce12, std::uint32_t counter) noexcept
{
    setKey(state_, key);
    state_[12] = counter;
    for (int i = 0; i < 3; ++i)
        state_[13 + i] = loadLe32(nonce12 + 4 * i);
}

ChaCha20 ChaCha20::withNonce8(const std::uint8_t* key, const std::uint8_t* nonce8, std::uint64_t counter) noexcept
{
    ChaCha20 c;
    setKey(c.state_, key);
    c.state_[12] = u32(counter);
    c.state_[13] = u32(counter >> 32);
    c.state_[14] = loadLe32(nonce8);
    c.state_[15] = loadLe32(nonce8 + 4);
    return c;
}

ChaCha20::~ChaCha20()
{
    secureClear(state_, sizeof state_);
    secureClear(block_, sizeof block_);
}

void ChaCha20::crypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept
{
    while (size) {
#ifdef CRYPT_X86_WIDE
        if (left_ == 0 && size >= 128 && wideLevel() != WideLevel::None) {
            // Whole blocks only: the rest of a last block stays in block_ for the next call.
            alignas(64) u8 stream[64 * kStreamBlocks];
            while (size >= 64) {
                const std::size_t blocks = size / 64 < kStreamBlocks ? size / 64 : kStreamBlocks;
                chachaStream(stream, state_, blocks);
                xorBytes(out, in, stream, 64 * blocks);
                out += 64 * blocks;
                in += 64 * blocks;
                size -= 64 * blocks;
            }
            secureClear(stream, sizeof stream);
            continue;
        }
#endif
#ifdef CRYPT_CHACHA_WIDE
        if (left_ == 0 && size >= kWideBytes) {
            const std::size_t groups = size / kWideBytes;
            chachaXorWide(out, in, groups, state_);
            out += groups * kWideBytes;
            in += groups * kWideBytes;
            size -= groups * kWideBytes;
            continue;
        }
#endif
        if (left_ == 0) {
            chachaBlock(block_, state_);
            // The counter of the original form is 64 bits. The RFC form must not reach the carry (see the header).
            if (++state_[12] == 0)
                ++state_[13];
            left_ = 64;
        }
        const std::size_t n = size < left_ ? size : left_;
        const u8* stream = block_ + (64 - left_);
        for (std::size_t i = 0; i < n; ++i)
            out[i] = u8(in[i] ^ stream[i]);
        out += n;
        in += n;
        size -= n;
        left_ -= n;
    }
}

// ---- Poly1305: the sum of the 17-byte blocks times powers of r, modulo 2^130 - 5, in five 26-bit limbs ----------

Poly1305::Poly1305(const std::uint8_t* key) noexcept
{
    r_[0] = loadLe32(key) & 0x3ffffffu;
    r_[1] = (loadLe32(key + 3) >> 2) & 0x3ffff03u;
    r_[2] = (loadLe32(key + 6) >> 4) & 0x3ffc0ffu;
    r_[3] = (loadLe32(key + 9) >> 6) & 0x3f03fffu;
    r_[4] = (loadLe32(key + 12) >> 8) & 0x00fffffu;
    for (int i = 0; i < 4; ++i)
        pad_[i] = loadLe32(key + 16 + 4 * i);
}

Poly1305::~Poly1305()
{
    secureClear(r_, sizeof r_);
    secureClear(h_, sizeof h_);
    secureClear(pad_, sizeof pad_);
    secureClear(pending_, sizeof pending_);
}

void Poly1305::blocks(const std::uint8_t* data, std::size_t count, std::uint32_t highBit) noexcept
{
#ifdef CRYPT_X86_WIDE
    if (highBit) {
        const std::size_t done = polyBlocksWide(h_, r_, data, count);
        data += 16 * done;
        count -= done;
    }
#endif
    const u32 r0 = r_[0], r1 = r_[1], r2 = r_[2], r3 = r_[3], r4 = r_[4];
    const u32 s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    u32 h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];
    for (; count; --count, data += 16) {
        h0 += loadLe32(data) & 0x3ffffffu;
        h1 += (loadLe32(data + 3) >> 2) & 0x3ffffffu;
        h2 += (loadLe32(data + 6) >> 4) & 0x3ffffffu;
        h3 += (loadLe32(data + 9) >> 6) & 0x3ffffffu;
        h4 += (loadLe32(data + 12) >> 8) | highBit;

        const u64 d0 = u64(h0) * r0 + u64(h1) * s4 + u64(h2) * s3 + u64(h3) * s2 + u64(h4) * s1;
        u64 d1 = u64(h0) * r1 + u64(h1) * r0 + u64(h2) * s4 + u64(h3) * s3 + u64(h4) * s2;
        u64 d2 = u64(h0) * r2 + u64(h1) * r1 + u64(h2) * r0 + u64(h3) * s4 + u64(h4) * s3;
        u64 d3 = u64(h0) * r3 + u64(h1) * r2 + u64(h2) * r1 + u64(h3) * r0 + u64(h4) * s4;
        u64 d4 = u64(h0) * r4 + u64(h1) * r3 + u64(h2) * r2 + u64(h3) * r1 + u64(h4) * r0;

        u32 c = u32(d0 >> 26);
        h0 = u32(d0) & 0x3ffffffu;
        d1 += c;
        c = u32(d1 >> 26);
        h1 = u32(d1) & 0x3ffffffu;
        d2 += c;
        c = u32(d2 >> 26);
        h2 = u32(d2) & 0x3ffffffu;
        d3 += c;
        c = u32(d3 >> 26);
        h3 = u32(d3) & 0x3ffffffu;
        d4 += c;
        c = u32(d4 >> 26);
        h4 = u32(d4) & 0x3ffffffu;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ffffffu;
        h1 += c;
    }
    h_[0] = h0;
    h_[1] = h1;
    h_[2] = h2;
    h_[3] = h3;
    h_[4] = h4;
}

void Poly1305::update(const void* data, std::size_t size) noexcept
{
    const auto* p = static_cast<const u8*>(data);
    if (filled_) {
        const std::size_t n = size < 16 - filled_ ? size : 16 - filled_;
        std::memcpy(pending_ + filled_, p, n);
        p += n;
        size -= n;
        filled_ += n;
        if (filled_ < 16)
            return;
        blocks(pending_, 1, 1u << 24);
        filled_ = 0;
    }
    blocks(p, size / 16, 1u << 24);
    p += size & ~std::size_t(15);
    size &= 15;
    if (size)
        std::memcpy(pending_, p, size);
    filled_ = size;
}

void Poly1305::finish(std::uint8_t* tag) noexcept
{
    if (filled_) {
        // The last block is short: its high bit is the byte 1 after the data, not bit 128.
        pending_[filled_] = 1;
        std::memset(pending_ + filled_ + 1, 0, 15 - filled_);
        blocks(pending_, 1, 0);
    }
    u32 h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];
    u32 c = h1 >> 26;
    h1 &= 0x3ffffffu;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffffu;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffffu;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffffu;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffffu;
    h1 += c;

    // g = h - p = h + 5 - 2^130. When g is not negative, h was p or more, and g is the result.
    u32 g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffffu;
    u32 g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffffu;
    u32 g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffffu;
    u32 g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffffu;
    const u32 g4 = h4 + c - (1u << 26);
    const u32 takeG = u32(maskFromBit(1 - (g4 >> 31)));
    h0 = (h0 & ~takeG) | (g0 & takeG);
    h1 = (h1 & ~takeG) | (g1 & takeG);
    h2 = (h2 & ~takeG) | (g2 & takeG);
    h3 = (h3 & ~takeG) | (g3 & takeG);
    h4 = (h4 & ~takeG) | (g4 & takeG);

    // The tag is (h + pad) mod 2^128.
    const u32 w0 = h0 | (h1 << 26), w1 = (h1 >> 6) | (h2 << 20), w2 = (h2 >> 12) | (h3 << 14), w3 = (h3 >> 18) | (h4 << 8);
    u64 f = u64(w0) + pad_[0];
    storeLe32(tag, u32(f));
    f = u64(w1) + pad_[1] + (f >> 32);
    storeLe32(tag + 4, u32(f));
    f = u64(w2) + pad_[2] + (f >> 32);
    storeLe32(tag + 8, u32(f));
    f = u64(w3) + pad_[3] + (f >> 32);
    storeLe32(tag + 12, u32(f));
}

// ---- the AEAD of RFC 8439 -----------------------------------------------------------------------------------------

namespace {

/// The tag over the associated data and the ciphertext, each padded to 16 bytes, and their two lengths.
void aeadTag(u8* tag, const u8* polyKey, const void* associated, std::size_t associatedSize, const u8* cipher,
             std::size_t size) noexcept
{
    static const u8 kZeros[16] = {};
    u8 lengths[16];
    storeLe64(lengths, associatedSize);
    storeLe64(lengths + 8, size);
    Poly1305 mac(polyKey);
    if (associatedSize) {
        mac.update(associated, associatedSize);
        mac.update(kZeros, (16 - associatedSize % 16) % 16);
    }
    mac.update(cipher, size);
    mac.update(kZeros, (16 - size % 16) % 16);
    mac.update(lengths, sizeof lengths);
    mac.finish(tag);
}

/// The stream of one AEAD message: block 0 is the key of the tag, the body starts at block 1. With the wide code the
/// first call to chachaStream makes both.
class AeadStream
{
public:
    AeadStream(const u8* key, const u8* nonce, std::size_t size) noexcept
    {
        setKey(state_, key);
        state_[12] = 0;
        for (int i = 0; i < 3; ++i)
            state_[13 + i] = loadLe32(nonce + 4 * i);
#ifdef CRYPT_X86_WIDE
        if (wideLevel() != WideLevel::None) {
            const std::size_t blocks = 1 + (size + 63) / 64;
            made_ = 64 * (blocks < kStreamBlocks ? blocks : kStreamBlocks);
            chachaStream(stream_, state_, made_ / 64);
            return;
        }
#endif
        (void)size;
        chachaBlock(stream_, state_);
        ++state_[12];
    }
    ~AeadStream()
    {
        secureClear(state_, sizeof state_);
        secureClear(stream_, made_ ? made_ : 64);
    }
    const u8* polyKey() const noexcept { return stream_; }

    void crypt(u8* out, const u8* in, std::size_t size) noexcept
    {
#ifdef CRYPT_X86_WIDE
        if (made_) {
            std::size_t at = 64;
            while (size) {
                const std::size_t n = size < made_ - at ? size : made_ - at;
                xorBytes(out, in, stream_ + at, n);
                out += n;
                in += n;
                size -= n;
                if (size) {
                    const std::size_t blocks = (size + 63) / 64;
                    made_ = 64 * kStreamBlocks;
                    chachaStream(stream_, state_, blocks < kStreamBlocks ? blocks : kStreamBlocks);
                    at = 0;
                }
            }
            return;
        }
#endif
        u8 key[32], nonce[12];
        for (int i = 0; i < 8; ++i)
            storeLe32(key + 4 * i, state_[4 + i]);
        for (int i = 0; i < 3; ++i)
            storeLe32(nonce + 4 * i, state_[13 + i]);
        ChaCha20 body(key, nonce, 1);
        body.crypt(out, in, size);
        secureClear(key, sizeof key);
    }

private:
    u32 state_[16];
#ifdef CRYPT_X86_WIDE
    alignas(64) u8 stream_[64 * kStreamBlocks];
#else
    u8 stream_[64];
#endif
    std::size_t made_ = 0;  ///< bytes of stream_ that the wide code made; 0: the portable code runs
};

/// HChaCha20: a 32-byte key from a key and 16 bytes (the XChaCha draft, section 2.2).
void hchacha20(u8* out, const u8* key, const u8* input16) noexcept
{
    u32 state[16];
    setKey(state, key);
    for (int i = 0; i < 4; ++i)
        state[12 + i] = loadLe32(input16 + 4 * i);
    u8 block[64];
    chachaBlock(block, state);
    // chachaBlock adds the input at the end, and HChaCha20 does not: take it off again.
    for (int i = 0; i < 4; ++i) {
        storeLe32(out + 4 * i, loadLe32(block + 4 * i) - state[i]);
        storeLe32(out + 16 + 4 * i, loadLe32(block + 48 + 4 * i) - state[12 + i]);
    }
    secureClear(state, sizeof state);
    secureClear(block, sizeof block);
}

}  // namespace

void chachaPolySeal(std::uint8_t* out, std::uint8_t* tag, const std::uint8_t* key, const std::uint8_t* nonce,
                    const void* associated, std::size_t associatedSize, const std::uint8_t* in,
                    std::size_t size) noexcept
{
    u8 polyKey[32];
    {
        AeadStream stream(key, nonce, size);
        std::memcpy(polyKey, stream.polyKey(), sizeof polyKey);
        stream.crypt(out, in, size);
    }
    aeadTag(tag, polyKey, associated, associatedSize, out, size);
    secureClear(polyKey, sizeof polyKey);
}

bool chachaPolyOpen(std::uint8_t* out, const std::uint8_t* key, const std::uint8_t* nonce, const void* associated,
                    std::size_t associatedSize, const std::uint8_t* in, std::size_t size,
                    const std::uint8_t* tag) noexcept
{
    u8 expected[16];
    AeadStream stream(key, nonce, size);
    aeadTag(expected, stream.polyKey(), associated, associatedSize, in, size);
    if (!equalConstantTime(expected, tag, 16))
        return false;
    stream.crypt(out, in, size);
    return true;
}

void xchachaPolySeal(std::uint8_t* out, std::uint8_t* tag, const std::uint8_t* key, const std::uint8_t* nonce24,
                     const void* associated, std::size_t associatedSize, const std::uint8_t* in,
                     std::size_t size) noexcept
{
    u8 subkey[32], nonce[12] = {};
    hchacha20(subkey, key, nonce24);
    std::memcpy(nonce + 4, nonce24 + 16, 8);
    chachaPolySeal(out, tag, subkey, nonce, associated, associatedSize, in, size);
    secureClear(subkey, sizeof subkey);
}

bool xchachaPolyOpen(std::uint8_t* out, const std::uint8_t* key, const std::uint8_t* nonce24, const void* associated,
                     std::size_t associatedSize, const std::uint8_t* in, std::size_t size,
                     const std::uint8_t* tag) noexcept
{
    u8 subkey[32], nonce[12] = {};
    hchacha20(subkey, key, nonce24);
    std::memcpy(nonce + 4, nonce24 + 16, 8);
    const bool ok = chachaPolyOpen(out, subkey, nonce, associated, associatedSize, in, size, tag);
    secureClear(subkey, sizeof subkey);
    return ok;
}

// ---- chacha20-poly1305@openssh.com --------------------------------------------------------------------------------

SshChaChaPoly::SshChaChaPoly(const std::uint8_t* key) noexcept { std::memcpy(key_, key, sizeof key_); }

SshChaChaPoly::~SshChaChaPoly() { secureClear(key_, sizeof key_); }

void SshChaChaPoly::cryptLength(std::uint8_t* out, const std::uint8_t* in, std::uint32_t sequence) const noexcept
{
    u8 nonce[8];
    storeBe64(nonce, sequence);
    ChaCha20 stream = ChaCha20::withNonce8(key_ + 32, nonce);
    stream.crypt(out, in, 4);
}

void SshChaChaPoly::seal(std::uint8_t* out, const std::uint8_t* packet, std::size_t size,
                         std::uint32_t sequence) const noexcept
{
    u8 nonce[8], polyKey[32] = {};
    storeBe64(nonce, sequence);
    cryptLength(out, packet, sequence);
    ChaCha20 body = ChaCha20::withNonce8(key_, nonce);
    body.crypt(polyKey, polyKey, sizeof polyKey);  // the start of block 0
    body = ChaCha20::withNonce8(key_, nonce, 1);
    body.crypt(out + 4, packet + 4, size - 4);
    Poly1305 mac(polyKey);
    mac.update(out, size);
    mac.finish(out + size);
    secureClear(polyKey, sizeof polyKey);
}

bool SshChaChaPoly::open(std::uint8_t* out, const std::uint8_t* packet, std::size_t size,
                         std::uint32_t sequence) const noexcept
{
    u8 nonce[8], polyKey[32] = {}, expected[16];
    storeBe64(nonce, sequence);
    ChaCha20 body = ChaCha20::withNonce8(key_, nonce);
    body.crypt(polyKey, polyKey, sizeof polyKey);
    Poly1305 mac(polyKey);
    mac.update(packet, size);
    mac.finish(expected);
    secureClear(polyKey, sizeof polyKey);
    if (!equalConstantTime(expected, packet + size, 16))
        return false;
    cryptLength(out, packet, sequence);
    body = ChaCha20::withNonce8(key_, nonce, 1);
    body.crypt(out + 4, packet + 4, size - 4);
    return true;
}

}  // namespace crypto
