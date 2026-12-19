// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/aes.hpp"

#include <cstring>

#include "aes_internal.hpp"
#include "crypt/random.hpp"

#if defined(__aarch64__) || defined(_M_ARM64)
#define CRYPT_AES_ARM 1
#include <arm_neon.h>
#if defined(__clang__)
#define CRYPT_AES_TARGET __attribute__((target("aes")))
#elif defined(__GNUC__)
#define CRYPT_AES_TARGET __attribute__((target("+aes")))
#else
#define CRYPT_AES_TARGET
#endif
#if defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#elif defined(_WIN32)
#include <windows.h>
#endif
#elif defined(__x86_64__) || defined(_M_X64)
#define CRYPT_AES_X64 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#if defined(__GNUC__) || defined(__clang__)
#define CRYPT_AES_TARGET __attribute__((target("aes,pclmul,sse4.1")))
#else
#define CRYPT_AES_TARGET
#endif
#else
#define CRYPT_AES_TARGET
#endif

namespace crypto {

namespace detail {

namespace {

/// The S-box on each of the 4 bytes of `w`. The word fills all 4 columns of a state, so ShiftRows changes nothing,
/// and one AES round with a zero key is SubBytes alone. No table: the key schedule is constant time too.
CRYPT_AES_TARGET inline u32 subWord(u32 w) noexcept
{
#if defined(CRYPT_AES_ARM)
    const uint8x16_t state = vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0));
    return vgetq_lane_u32(vreinterpretq_u32_u8(state), 0);
#elif defined(CRYPT_AES_X64)
    return u32(_mm_cvtsi128_si32(_mm_aesenclast_si128(_mm_set1_epi32(int(w)), _mm_setzero_si128())));
#else
    return w;
#endif
}

}  // namespace

CRYPT_AES_TARGET void aesExpandKey(AesKey& key, const u8* bytes, std::size_t size) noexcept
{
    // FIPS 197, section 5.2. A word holds its 4 bytes with the first byte lowest.
    const int nk = int(size / 4), total = 4 * (nk + 7);
    key.rounds = nk + 6;
    u32 w[60];
    for (int i = 0; i < nk; ++i)
        w[i] = loadLe32(bytes + 4 * i);
    u32 rcon = 1;
    for (int i = nk; i < total; ++i) {
        u32 t = w[i - 1];
        if (i % nk == 0) {
            t = subWord((t >> 8) | (t << 24)) ^ rcon;
            rcon = ((rcon << 1) ^ ((rcon >> 7) * 0x11b)) & 0xff;
        } else if (nk > 6 && i % nk == 4) {
            t = subWord(t);
        }
        w[i] = w[i - nk] ^ t;
    }
    for (int i = 0; i < total; ++i)
        storeLe32(key.round[i / 4] + 4 * (i % 4), w[i]);
    secureClear(w, sizeof w);
}

CRYPT_AES_TARGET void aesEncryptBlocks(const AesKey& key, u8* out, const u8* in, std::size_t blocks) noexcept
{
#if defined(CRYPT_AES_ARM)
    for (; blocks; --blocks, in += 16, out += 16) {
        uint8x16_t state = vld1q_u8(in);
        for (int r = 0; r < key.rounds - 1; ++r)
            state = vaesmcq_u8(vaeseq_u8(state, vld1q_u8(key.round[r])));
        state = veorq_u8(vaeseq_u8(state, vld1q_u8(key.round[key.rounds - 1])), vld1q_u8(key.round[key.rounds]));
        vst1q_u8(out, state);
    }
#elif defined(CRYPT_AES_X64)
    for (; blocks; --blocks, in += 16, out += 16) {
        __m128i state = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in)),
                                      _mm_loadu_si128(reinterpret_cast<const __m128i*>(key.round[0])));
        for (int r = 1; r < key.rounds; ++r)
            state = _mm_aesenc_si128(state, _mm_loadu_si128(reinterpret_cast<const __m128i*>(key.round[r])));
        state = _mm_aesenclast_si128(state, _mm_loadu_si128(reinterpret_cast<const __m128i*>(key.round[key.rounds])));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out), state);
    }
#else
    (void)key, (void)out, (void)in, (void)blocks;
#endif
}

CRYPT_AES_TARGET void aesDecryptBlocks(const AesKey& key, u8* out, const u8* in, std::size_t blocks) noexcept
{
    // The equivalent inverse cipher (FIPS 197, section 5.3.5): the round keys in the opposite order, the middle ones
    // through InvMixColumns.
#if defined(CRYPT_AES_ARM)
    uint8x16_t inverse[15];
    inverse[0] = vld1q_u8(key.round[key.rounds]);
    for (int r = 1; r < key.rounds; ++r)
        inverse[r] = vaesimcq_u8(vld1q_u8(key.round[key.rounds - r]));
    inverse[key.rounds] = vld1q_u8(key.round[0]);
    for (; blocks; --blocks, in += 16, out += 16) {
        uint8x16_t state = vld1q_u8(in);
        for (int r = 0; r < key.rounds - 1; ++r)
            state = vaesimcq_u8(vaesdq_u8(state, inverse[r]));
        state = veorq_u8(vaesdq_u8(state, inverse[key.rounds - 1]), inverse[key.rounds]);
        vst1q_u8(out, state);
    }
    secureClear(inverse, sizeof inverse);
#elif defined(CRYPT_AES_X64)
    __m128i inverse[15];
    inverse[0] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key.round[key.rounds]));
    for (int r = 1; r < key.rounds; ++r)
        inverse[r] = _mm_aesimc_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(key.round[key.rounds - r])));
    inverse[key.rounds] = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key.round[0]));
    for (; blocks; --blocks, in += 16, out += 16) {
        __m128i state = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in)), inverse[0]);
        for (int r = 1; r < key.rounds; ++r)
            state = _mm_aesdec_si128(state, inverse[r]);
        state = _mm_aesdeclast_si128(state, inverse[key.rounds]);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out), state);
    }
    secureClear(inverse, sizeof inverse);
#else
    (void)key, (void)out, (void)in, (void)blocks;
#endif
}

namespace {

/// The 127-bit product of two polynomials over GF(2) of 64 coefficients each: one instruction of the processor.
CRYPT_AES_TARGET inline void clmul(u64 a, u64 b, u64& high, u64& low) noexcept
{
#if defined(CRYPT_AES_ARM)
    const uint64x2_t product = vreinterpretq_u64_p128(vmull_p64(poly64_t(a), poly64_t(b)));
    low = vgetq_lane_u64(product, 0);
    high = vgetq_lane_u64(product, 1);
#elif defined(CRYPT_AES_X64)
    const __m128i product = _mm_clmulepi64_si128(_mm_cvtsi64_si128(static_cast<long long>(a)),
                                                 _mm_cvtsi64_si128(static_cast<long long>(b)), 0);
    low = u64(_mm_cvtsi128_si64(product));
    high = u64(_mm_extract_epi64(product, 1));
#else
    (void)a, (void)b;
    high = low = 0;
#endif
}

inline u64 loadBe64(const u8* p) noexcept
{
    u64 v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | p[i];
    return v;
}

inline void storeBe64(u8* p, u64 v) noexcept
{
    for (int i = 7; i >= 0; --i, v >>= 8)
        p[i] = u8(v);
}

}  // namespace

/// y = y * h in the field of GCM. A block is a number of 128 bits with its first byte highest, so the coefficient of
/// x^i is bit 127 - i: the polynomials are in reversed bit order.
CRYPT_AES_TARGET static void ghashMultiply(u64 y[2], const u64 h[2]) noexcept
{
    // The 255-bit product p3..p0 of the two numbers (Karatsuba: 3 multiplications).
    u64 lowHigh, lowLow, highHigh, highLow, midHigh, midLow;
    clmul(y[1], h[1], lowHigh, lowLow);
    clmul(y[0], h[0], highHigh, highLow);
    clmul(y[0] ^ y[1], h[0] ^ h[1], midHigh, midLow);
    midHigh ^= lowHigh ^ highHigh;
    midLow ^= lowLow ^ highLow;
    const u64 p0 = lowLow, p1 = lowHigh ^ midLow, p2 = highLow ^ midHigh, p3 = highHigh;
    // In reversed bit order the product of the polynomials is that number shifted left by 1: the coefficient of x^k is
    // bit 255 - k of z3..z0.
    u64 z3 = (p3 << 1) | (p2 >> 63), z2 = (p2 << 1) | (p1 >> 63), z1 = (p1 << 1) | (p0 >> 63);
    const u64 z0 = p0 << 1;
    // Reduction: z1:z0 has x^128 to x^255, and x^128 = x^7 + x^2 + x + 1. A bit j of the low half goes to the bits
    // j, j-1, j-2 and j-7 of the high half; a position below 0 is in the top of the low half again.
    z1 ^= (z0 << 63) ^ (z0 << 62) ^ (z0 << 57);
    z2 ^= z0 ^ (z0 >> 1) ^ (z0 >> 2) ^ (z0 >> 7) ^ (z1 << 63) ^ (z1 << 62) ^ (z1 << 57);
    z3 ^= z1 ^ (z1 >> 1) ^ (z1 >> 2) ^ (z1 >> 7);
    y[0] = z3;
    y[1] = z2;
}

}  // namespace detail

bool aesAvailable() noexcept
{
#if defined(CRYPT_AES_ARM) && defined(__APPLE__)
    return true;  // each Apple arm64 processor has AES and PMULL
#elif defined(CRYPT_AES_ARM) && defined(__linux__)
    static const bool has = (getauxval(AT_HWCAP) & (HWCAP_AES | HWCAP_PMULL)) == (HWCAP_AES | HWCAP_PMULL);
    return has;
#elif defined(CRYPT_AES_ARM) && defined(_WIN32)
    static const bool has = IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0;
    return has;
#elif defined(CRYPT_AES_X64)
    static const bool has = [] {
#if defined(_MSC_VER)
        int r[4];
        __cpuid(r, 1);
        const unsigned c = unsigned(r[2]);
#else
        unsigned a, b, c, d;
        if (!__get_cpuid(1, &a, &b, &c, &d))
            return false;
#endif
        // AES (bit 25), PCLMULQDQ (bit 1), SSE4.1 (bit 19) and SSSE3 (bit 9)
        const unsigned need = (1u << 25) | (1u << 1) | (1u << 19) | (1u << 9);
        return (c & need) == need;
    }();
    return has;
#else
    return false;
#endif
}

AesCtr::AesCtr(const std::uint8_t* key, std::size_t keyBytes, const std::uint8_t* counter) noexcept
{
    detail::AesKey expanded;
    detail::aesExpandKey(expanded, key, keyBytes);
    std::memcpy(roundKeys_, expanded.round, sizeof roundKeys_);
    rounds_ = expanded.rounds;
    std::memcpy(counter_, counter, sizeof counter_);
    secureClear(&expanded, sizeof expanded);
}

AesCtr::~AesCtr()
{
    secureClear(roundKeys_, sizeof roundKeys_);
    secureClear(block_, sizeof block_);
}

void AesCtr::crypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept
{
    detail::AesKey key;
    std::memcpy(key.round, roundKeys_, sizeof roundKeys_);
    key.rounds = rounds_;
    while (size) {
        if (left_ == 0) {
            detail::aesEncryptBlocks(key, block_, counter_, 1);
            for (int i = 15; i >= 0 && ++counter_[i] == 0; --i) {
            }
            left_ = 16;
        }
        const std::size_t n = size < left_ ? size : left_;
        const std::uint8_t* stream = block_ + (16 - left_);
        for (std::size_t i = 0; i < n; ++i)
            out[i] = std::uint8_t(in[i] ^ stream[i]);
        out += n;
        in += n;
        size -= n;
        left_ -= n;
    }
    secureClear(&key, sizeof key);
}

// ---- CBC

AesCbc::AesCbc(const std::uint8_t* key, std::size_t keyBytes, const std::uint8_t* iv) noexcept
{
    detail::AesKey expanded;
    detail::aesExpandKey(expanded, key, keyBytes);
    std::memcpy(roundKeys_, expanded.round, sizeof roundKeys_);
    rounds_ = expanded.rounds;
    std::memcpy(chain_, iv, sizeof chain_);
    secureClear(&expanded, sizeof expanded);
}

AesCbc::~AesCbc()
{
    secureClear(roundKeys_, sizeof roundKeys_);
    secureClear(chain_, sizeof chain_);
}

void AesCbc::encrypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept
{
    detail::AesKey key;
    std::memcpy(key.round, roundKeys_, sizeof roundKeys_);
    key.rounds = rounds_;
    for (; size >= 16; out += 16, in += 16, size -= 16) {
        for (int i = 0; i < 16; ++i)
            chain_[i] ^= in[i];
        detail::aesEncryptBlocks(key, chain_, chain_, 1);
        std::memcpy(out, chain_, 16);
    }
    secureClear(&key, sizeof key);
}

void AesCbc::decrypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept
{
    detail::AesKey key;
    std::memcpy(key.round, roundKeys_, sizeof roundKeys_);
    key.rounds = rounds_;
    std::uint8_t cipher[16], block[16];
    for (; size >= 16; out += 16, in += 16, size -= 16) {
        std::memcpy(cipher, in, 16);  // `out` can be `in`
        detail::aesDecryptBlocks(key, block, cipher, 1);
        for (int i = 0; i < 16; ++i)
            out[i] = std::uint8_t(block[i] ^ chain_[i]);
        std::memcpy(chain_, cipher, 16);
    }
    secureClear(&key, sizeof key);
    secureClear(block, sizeof block);
}

// ---- GCM

namespace {

/// Adds `size` bytes to the hash `y`: each block of 16 bytes, the last one with zero bytes after it.
void ghashUpdate(std::uint64_t y[2], const std::uint64_t h[2], const std::uint8_t* data, std::size_t size) noexcept
{
    for (; size >= 16; data += 16, size -= 16) {
        y[0] ^= detail::loadBe64(data);
        y[1] ^= detail::loadBe64(data + 8);
        detail::ghashMultiply(y, h);
    }
    if (size) {
        std::uint8_t block[16] = {};
        std::memcpy(block, data, size);
        y[0] ^= detail::loadBe64(block);
        y[1] ^= detail::loadBe64(block + 8);
        detail::ghashMultiply(y, h);
    }
}

}  // namespace

AesGcm::AesGcm(const std::uint8_t* key, std::size_t keyBytes) noexcept
{
    detail::AesKey expanded;
    detail::aesExpandKey(expanded, key, keyBytes);
    std::memcpy(roundKeys_, expanded.round, sizeof roundKeys_);
    rounds_ = expanded.rounds;
    std::uint8_t block[16] = {};
    detail::aesEncryptBlocks(expanded, block, block, 1);
    h_[0] = detail::loadBe64(block);
    h_[1] = detail::loadBe64(block + 8);
    secureClear(&expanded, sizeof expanded);
    secureClear(block, sizeof block);
}

AesGcm::~AesGcm()
{
    secureClear(roundKeys_, sizeof roundKeys_);
    secureClear(h_, sizeof h_);
}

void AesGcm::crypt(std::uint8_t* out, const std::uint8_t* nonce, const std::uint8_t* in, std::size_t size) const noexcept
{
    detail::AesKey key;
    std::memcpy(key.round, roundKeys_, sizeof roundKeys_);
    key.rounds = rounds_;
    // A counter block: the nonce, then a 32-bit counter. Block 1 is for the tag; the data starts at block 2.
    std::uint8_t blocks[8 * 16];
    std::uint32_t count = 2;
    while (size) {
        const std::size_t n = size < sizeof blocks ? size : sizeof blocks;
        const std::size_t blockCount = (n + 15) / 16;
        for (std::size_t i = 0; i < blockCount; ++i, ++count) {
            std::memcpy(blocks + 16 * i, nonce, 12);
            blocks[16 * i + 12] = std::uint8_t(count >> 24);
            blocks[16 * i + 13] = std::uint8_t(count >> 16);
            blocks[16 * i + 14] = std::uint8_t(count >> 8);
            blocks[16 * i + 15] = std::uint8_t(count);
        }
        detail::aesEncryptBlocks(key, blocks, blocks, blockCount);
        for (std::size_t i = 0; i < n; ++i)
            out[i] = std::uint8_t(in[i] ^ blocks[i]);
        out += n;
        in += n;
        size -= n;
    }
    secureClear(&key, sizeof key);
    secureClear(blocks, sizeof blocks);
}

void AesGcm::tagOf(std::uint8_t* tag, const std::uint8_t* nonce, const void* associated, std::size_t associatedSize,
                   const std::uint8_t* cipher, std::size_t size) const noexcept
{
    std::uint64_t y[2] = {0, 0};
    ghashUpdate(y, h_, static_cast<const std::uint8_t*>(associated), associatedSize);
    ghashUpdate(y, h_, cipher, size);
    y[0] ^= std::uint64_t(associatedSize) * 8;
    y[1] ^= std::uint64_t(size) * 8;
    detail::ghashMultiply(y, h_);

    detail::AesKey key;
    std::memcpy(key.round, roundKeys_, sizeof roundKeys_);
    key.rounds = rounds_;
    std::uint8_t block[16];
    std::memcpy(block, nonce, 12);
    block[12] = block[13] = block[14] = 0;
    block[15] = 1;
    detail::aesEncryptBlocks(key, block, block, 1);
    detail::storeBe64(tag, y[0] ^ detail::loadBe64(block));
    detail::storeBe64(tag + 8, y[1] ^ detail::loadBe64(block + 8));
    secureClear(&key, sizeof key);
    secureClear(block, sizeof block);
}

void AesGcm::seal(std::uint8_t* out, std::uint8_t* tag, const std::uint8_t* nonce, const void* associated,
                  std::size_t associatedSize, const std::uint8_t* in, std::size_t size) const noexcept
{
    crypt(out, nonce, in, size);
    tagOf(tag, nonce, associated, associatedSize, out, size);
}

bool AesGcm::open(std::uint8_t* out, const std::uint8_t* nonce, const void* associated, std::size_t associatedSize,
                  const std::uint8_t* in, std::size_t size, const std::uint8_t* tag) const noexcept
{
    std::uint8_t expected[16];
    tagOf(expected, nonce, associated, associatedSize, in, size);
    if (!equalConstantTime(expected, tag, sizeof expected))
        return false;
    crypt(out, nonce, in, size);
    return true;
}

}  // namespace crypto
