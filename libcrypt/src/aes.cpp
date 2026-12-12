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
#define CRYPT_AES_TARGET __attribute__((target("aes,sse4.1")))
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

}  // namespace crypto
