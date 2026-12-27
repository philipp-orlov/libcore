// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "chacha_x86.hpp"

#ifdef CRYPT_X86_WIDE

#include <immintrin.h>

#include <algorithm>
#include <atomic>
#include <cstring>

#include "crypt/random.hpp"

#define CRYPT_AVX2 __attribute__((target("avx2")))
#define CRYPT_AVX512 __attribute__((target("avx512f,avx512vl,avx512bw")))

namespace crypto::detail {

namespace {
WideLevel supported() noexcept
{
    __builtin_cpu_init();
    if (__builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl") && __builtin_cpu_supports("avx512bw"))
        return WideLevel::Avx512;
    return __builtin_cpu_supports("avx2") ? WideLevel::Avx2 : WideLevel::None;
}
std::atomic<int> levelInUse{-1};  // -1: not looked up yet
}  // namespace

WideLevel wideLevel() noexcept
{
    int level = levelInUse.load(std::memory_order_relaxed);
    if (level < 0) {
        level = int(supported());
        levelInUse.store(level, std::memory_order_relaxed);
    }
    return WideLevel(level);
}

void limitWideLevel(WideLevel most) noexcept
{
    levelInUse.store(std::min(int(most), int(supported())), std::memory_order_relaxed);
}

// ---- ChaCha20: one word of the state per register, one block per lane ---------------------------------------------

#define CRYPT_ROUNDS(QUARTER)                \
    for (int round = 0; round < 10; ++round) { \
        QUARTER(0, 4, 8, 12)                 \
        QUARTER(1, 5, 9, 13)                 \
        QUARTER(2, 6, 10, 14)                \
        QUARTER(3, 7, 11, 15)                \
        QUARTER(0, 5, 10, 15)                \
        QUARTER(1, 6, 11, 12)                \
        QUARTER(2, 7, 8, 13)                 \
        QUARTER(3, 4, 9, 14)                 \
    }

namespace {

CRYPT_AVX2 void stream8(u8* out, const u32* state) noexcept
{
    __m256i x[16], start[16];
    for (int i = 0; i < 16; ++i)
        start[i] = _mm256_set1_epi32(int(state[i]));
    alignas(32) u32 low[8], high[8];
    for (u32 lane = 0; lane < 8; ++lane) {
        low[lane] = state[12] + lane;
        high[lane] = state[13] + (low[lane] < lane);
    }
    start[12] = _mm256_load_si256(reinterpret_cast<const __m256i*>(low));
    start[13] = _mm256_load_si256(reinterpret_cast<const __m256i*>(high));
    for (int i = 0; i < 16; ++i)
        x[i] = start[i];
    const __m256i by16 = _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10,
                                          11, 8, 9, 14, 15, 12, 13);
    const __m256i by8 = _mm256_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8,
                                         9, 10, 15, 12, 13, 14);
#define CRYPT_QUARTER(a, b, c, d)                                                                  \
    x[a] = _mm256_add_epi32(x[a], x[b]);                                                           \
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), by16);                                \
    x[c] = _mm256_add_epi32(x[c], x[d]);                                                           \
    x[b] = _mm256_xor_si256(x[b], x[c]);                                                           \
    x[b] = _mm256_or_si256(_mm256_slli_epi32(x[b], 12), _mm256_srli_epi32(x[b], 20));              \
    x[a] = _mm256_add_epi32(x[a], x[b]);                                                           \
    x[d] = _mm256_shuffle_epi8(_mm256_xor_si256(x[d], x[a]), by8);                                 \
    x[c] = _mm256_add_epi32(x[c], x[d]);                                                           \
    x[b] = _mm256_xor_si256(x[b], x[c]);                                                           \
    x[b] = _mm256_or_si256(_mm256_slli_epi32(x[b], 7), _mm256_srli_epi32(x[b], 25));
    CRYPT_ROUNDS(CRYPT_QUARTER)
#undef CRYPT_QUARTER
    for (int i = 0; i < 16; ++i)
        x[i] = _mm256_add_epi32(x[i], start[i]);
    // Two 8 by 8 transpositions: words 0 to 7 and words 8 to 15 of each block.
    for (int half = 0; half < 2; ++half) {
        const __m256i* v = x + 8 * half;
        __m256i t[8], u[8];
        for (int i = 0; i < 4; ++i) {
            t[2 * i] = _mm256_unpacklo_epi32(v[2 * i], v[2 * i + 1]);
            t[2 * i + 1] = _mm256_unpackhi_epi32(v[2 * i], v[2 * i + 1]);
        }
        for (int i = 0; i < 2; ++i) {
            u[4 * i] = _mm256_unpacklo_epi64(t[4 * i], t[4 * i + 2]);
            u[4 * i + 1] = _mm256_unpackhi_epi64(t[4 * i], t[4 * i + 2]);
            u[4 * i + 2] = _mm256_unpacklo_epi64(t[4 * i + 1], t[4 * i + 3]);
            u[4 * i + 3] = _mm256_unpackhi_epi64(t[4 * i + 1], t[4 * i + 3]);
        }
        for (int i = 0; i < 4; ++i) {
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + 64 * i + 32 * half),
                                _mm256_permute2x128_si256(u[i], u[i + 4], 0x20));
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + 64 * (i + 4) + 32 * half),
                                _mm256_permute2x128_si256(u[i], u[i + 4], 0x31));
        }
    }
    secureClear(x, sizeof x);
}

CRYPT_AVX512 void stream16(u8* out, const u32* state) noexcept
{
    __m512i x[16], start[16];
    for (int i = 0; i < 16; ++i)
        start[i] = _mm512_set1_epi32(int(state[i]));
    const __m512i lanes = _mm512_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    start[12] = _mm512_add_epi32(start[12], lanes);
    start[13] = _mm512_mask_add_epi32(start[13], _mm512_cmplt_epu32_mask(start[12], lanes), start[13], _mm512_set1_epi32(1));
    for (int i = 0; i < 16; ++i)
        x[i] = start[i];
#define CRYPT_STEP(a, b, c, bits)                                  \
    x[a] = _mm512_add_epi32(x[a], x[b]);                           \
    x[c] = _mm512_rol_epi32(_mm512_xor_si512(x[c], x[a]), bits);
#define CRYPT_QUARTER(a, b, c, d) CRYPT_STEP(a, b, d, 16) CRYPT_STEP(c, d, b, 12) CRYPT_STEP(a, b, d, 8) CRYPT_STEP(c, d, b, 7)
    CRYPT_ROUNDS(CRYPT_QUARTER)
#undef CRYPT_QUARTER
#undef CRYPT_STEP
    __m512i t[16], u[16];
    for (int i = 0; i < 16; ++i)
        x[i] = _mm512_add_epi32(x[i], start[i]);
    for (int i = 0; i < 8; ++i) {
        t[2 * i] = _mm512_unpacklo_epi32(x[2 * i], x[2 * i + 1]);
        t[2 * i + 1] = _mm512_unpackhi_epi32(x[2 * i], x[2 * i + 1]);
    }
    for (int i = 0; i < 4; ++i) {
        u[4 * i] = _mm512_unpacklo_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 1] = _mm512_unpackhi_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 2] = _mm512_unpacklo_epi64(t[4 * i + 1], t[4 * i + 3]);
        u[4 * i + 3] = _mm512_unpackhi_epi64(t[4 * i + 1], t[4 * i + 3]);
    }
    // u[4k + i] has the words 4k to 4k+3 of the blocks i, i+4, i+8, i+12, one per 128-bit lane.
    for (int i = 0; i < 4; ++i) {
        const __m512i a = _mm512_shuffle_i32x4(u[i], u[4 + i], 0x88), b = _mm512_shuffle_i32x4(u[8 + i], u[12 + i], 0x88);
        const __m512i c = _mm512_shuffle_i32x4(u[i], u[4 + i], 0xdd), d = _mm512_shuffle_i32x4(u[8 + i], u[12 + i], 0xdd);
        _mm512_storeu_si512(out + 64 * i, _mm512_shuffle_i32x4(a, b, 0x88));
        _mm512_storeu_si512(out + 64 * (i + 8), _mm512_shuffle_i32x4(a, b, 0xdd));
        _mm512_storeu_si512(out + 64 * (i + 4), _mm512_shuffle_i32x4(c, d, 0x88));
        _mm512_storeu_si512(out + 64 * (i + 12), _mm512_shuffle_i32x4(c, d, 0xdd));
    }
    secureClear(x, sizeof x);
}

void advance(u32* state, std::size_t blocks) noexcept
{
    state[12] += u32(blocks);
    state[13] += state[12] < blocks;
}

CRYPT_AVX2 void xorAvx2(u8* out, const u8* in, const u8* stream, std::size_t size) noexcept
{
    std::size_t i = 0;
    for (; i + 32 <= size; i += 32)
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + i),
                            _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + i)),
                                             _mm256_loadu_si256(reinterpret_cast<const __m256i*>(stream + i))));
    for (; i < size; ++i)
        out[i] = u8(in[i] ^ stream[i]);
}

CRYPT_AVX512 void xorAvx512(u8* out, const u8* in, const u8* stream, std::size_t size) noexcept
{
    std::size_t i = 0;
    for (; i + 64 <= size; i += 64)
        _mm512_storeu_si512(out + i, _mm512_xor_si512(_mm512_loadu_si512(in + i), _mm512_loadu_si512(stream + i)));
    if (i < size) {
        const __mmask64 mask = (__mmask64(1) << (size - i)) - 1;
        _mm512_mask_storeu_epi8(out + i, mask,
                                _mm512_xor_si512(_mm512_maskz_loadu_epi8(mask, in + i), _mm512_loadu_si512(stream + i)));
    }
}

}  // namespace

void chachaStream(u8* out, u32* state, std::size_t blocks) noexcept
{
    const std::size_t made = blocks;
    if (blocks > 8 && wideLevel() == WideLevel::Avx512) {
        stream16(out, state);
        advance(state, made);
        return;
    }
    const std::size_t first = blocks < 8 ? blocks : 8;
    stream8(out, state);
    advance(state, first);
    if (blocks > 8) {
        stream8(out + 512, state);
        advance(state, made - first);
    }
}

void xorBytes(u8* out, const u8* in, const u8* stream, std::size_t size) noexcept
{
    if (wideLevel() == WideLevel::Avx512)
        xorAvx512(out, in, stream, size);
    else
        xorAvx2(out, in, stream, size);
}

// ---- Poly1305: N blocks at a time. With H the sum so far, H = H * r^N + (N blocks), lane by lane; at the end the lanes
// are multiplied by r^N, ..., r^1 and added. -----------------------------------------------------------------------

namespace {

constexpr u32 kMask26 = 0x3ffffff;

/// a = a * b mod 2^130 - 5, partly reduced: every limb below 2^26 + 2^8.
void polyMul(u32* a, const u32* b) noexcept
{
    const u64 s1 = b[1] * 5u, s2 = b[2] * 5u, s3 = b[3] * 5u, s4 = b[4] * 5u;
    u64 d0 = u64(a[0]) * b[0] + a[1] * s4 + a[2] * s3 + a[3] * s2 + a[4] * s1;
    u64 d1 = u64(a[0]) * b[1] + u64(a[1]) * b[0] + a[2] * s4 + a[3] * s3 + a[4] * s2;
    u64 d2 = u64(a[0]) * b[2] + u64(a[1]) * b[1] + u64(a[2]) * b[0] + a[3] * s4 + a[4] * s3;
    u64 d3 = u64(a[0]) * b[3] + u64(a[1]) * b[2] + u64(a[2]) * b[1] + u64(a[3]) * b[0] + a[4] * s4;
    u64 d4 = u64(a[0]) * b[4] + u64(a[1]) * b[3] + u64(a[2]) * b[2] + u64(a[3]) * b[1] + u64(a[4]) * b[0];
    d1 += d0 >> 26;
    d2 += d1 >> 26;
    d3 += d2 >> 26;
    d4 += d3 >> 26;
    d0 = (d0 & kMask26) + (d4 >> 26) * 5;
    d1 = (d1 & kMask26) + (d0 >> 26);
    a[0] = u32(d0) & kMask26;
    a[1] = u32(d1);
    a[2] = u32(d2) & kMask26;
    a[3] = u32(d3) & kMask26;
    a[4] = u32(d4) & kMask26;
}

/// The five sums of the lanes, reduced into `h`.
void polyFold(u32* h, const u64* sums) noexcept
{
    u64 d0 = sums[0], d1 = sums[1], d2 = sums[2], d3 = sums[3], d4 = sums[4];
    d1 += d0 >> 26;
    d2 += d1 >> 26;
    d3 += d2 >> 26;
    d4 += d3 >> 26;
    d0 = (d0 & kMask26) + (d4 >> 26) * 5;
    d1 = (d1 & kMask26) + (d0 >> 26);
    h[0] = u32(d0) & kMask26;
    h[1] = u32(d1);
    h[2] = u32(d2) & kMask26;
    h[3] = u32(d3) & kMask26;
    h[4] = u32(d4) & kMask26;
}

// The two sizes differ only in the names of the instructions and in how the message is loaded.
#define CRYPT_POLY_MUL(V, ADD, MUL, SRL, AND, SLL)                                                                  \
    {                                                                                                               \
        const V d0 = ADD(ADD(ADD(MUL(h0, r0), MUL(h1, s4)), ADD(MUL(h2, s3), MUL(h3, s2))), MUL(h4, s1));            \
        V d1 = ADD(ADD(ADD(MUL(h0, r1), MUL(h1, r0)), ADD(MUL(h2, s4), MUL(h3, s3))), MUL(h4, s2));                  \
        V d2 = ADD(ADD(ADD(MUL(h0, r2), MUL(h1, r1)), ADD(MUL(h2, r0), MUL(h3, s4))), MUL(h4, s3));                  \
        V d3 = ADD(ADD(ADD(MUL(h0, r3), MUL(h1, r2)), ADD(MUL(h2, r1), MUL(h3, r0))), MUL(h4, s4));                  \
        V d4 = ADD(ADD(ADD(MUL(h0, r4), MUL(h1, r3)), ADD(MUL(h2, r2), MUL(h3, r1))), MUL(h4, r0));                  \
        d1 = ADD(d1, SRL(d0, 26));                                                                                  \
        d4 = ADD(d4, SRL(d3, 26));                                                                                  \
        h3 = AND(d3, mask);                                                                                         \
        d2 = ADD(d2, SRL(d1, 26));                                                                                  \
        h1 = AND(d1, mask);                                                                                         \
        const V c4 = SRL(d4, 26);                                                                                   \
        h4 = AND(d4, mask);                                                                                         \
        h0 = ADD(AND(d0, mask), ADD(c4, SLL(c4, 2)));                                                               \
        h3 = ADD(h3, SRL(d2, 26));                                                                                  \
        h2 = AND(d2, mask);                                                                                         \
        h1 = ADD(h1, SRL(h0, 26));                                                                                  \
        h0 = AND(h0, mask);                                                                                         \
        h4 = ADD(h4, SRL(h3, 26));                                                                                  \
        h3 = AND(h3, mask);                                                                                         \
    }

#define CRYPT_POLY_ADD_MESSAGE(ADD, AND, OR, SRL, SLL)                     \
    h0 = ADD(h0, AND(low, mask));                                          \
    h1 = ADD(h1, AND(SRL(low, 26), mask));                                 \
    h2 = ADD(h2, AND(OR(SRL(low, 52), SLL(high, 12)), mask));              \
    h3 = ADD(h3, AND(SRL(high, 14), mask));                                \
    h4 = ADD(h4, OR(SRL(high, 40), highBit));

CRYPT_AVX2 std::size_t blocks4(u32* h, const u32* r, const u8* data, std::size_t count) noexcept
{
    constexpr int kLanes = 4;
    const std::size_t groups = count / kLanes;
    u32 power[kLanes][5];
    std::memcpy(power[0], r, sizeof power[0]);
    for (int i = 1; i < kLanes; ++i) {
        std::memcpy(power[i], power[i - 1], sizeof power[i]);
        polyMul(power[i], r);
    }
    const __m256i mask = _mm256_set1_epi64x(kMask26), highBit = _mm256_set1_epi64x(1 << 24);
    // Through memory: for the shorter forms GCC 9 takes an encoding of vmovq that valgrind does not know.
    alignas(32) u64 start[5][kLanes] = {{h[0]}, {h[1]}, {h[2]}, {h[3]}, {h[4]}};
#define CRYPT_START(i) _mm256_load_si256(reinterpret_cast<const __m256i*>(start[i]))
    __m256i h0 = CRYPT_START(0), h1 = CRYPT_START(1), h2 = CRYPT_START(2), h3 = CRYPT_START(3), h4 = CRYPT_START(4);
#undef CRYPT_START
    const u32* last = power[kLanes - 1];
    __m256i r0 = _mm256_set1_epi64x(last[0]), r1 = _mm256_set1_epi64x(last[1]), r2 = _mm256_set1_epi64x(last[2]),
            r3 = _mm256_set1_epi64x(last[3]), r4 = _mm256_set1_epi64x(last[4]);
    const __m256i five = _mm256_set1_epi64x(5);
    __m256i s1 = _mm256_mul_epu32(r1, five), s2 = _mm256_mul_epu32(r2, five), s3 = _mm256_mul_epu32(r3, five),
            s4 = _mm256_mul_epu32(r4, five);
    for (std::size_t group = 0; group < groups; ++group, data += 64) {
        if (group)
            CRYPT_POLY_MUL(__m256i, _mm256_add_epi64, _mm256_mul_epu32, _mm256_srli_epi64, _mm256_and_si256,
                           _mm256_slli_epi64)
        const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data)),
                      b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + 32));
        const __m256i low = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(a, b), 0xd8),
                      high = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(a, b), 0xd8);
        CRYPT_POLY_ADD_MESSAGE(_mm256_add_epi64, _mm256_and_si256, _mm256_or_si256, _mm256_srli_epi64, _mm256_slli_epi64)
    }
#define CRYPT_POWERS(i) _mm256_set_epi64x(power[0][i], power[1][i], power[2][i], power[3][i])
    r0 = CRYPT_POWERS(0);
    r1 = CRYPT_POWERS(1);
    r2 = CRYPT_POWERS(2);
    r3 = CRYPT_POWERS(3);
    r4 = CRYPT_POWERS(4);
#undef CRYPT_POWERS
    s1 = _mm256_mul_epu32(r1, five);
    s2 = _mm256_mul_epu32(r2, five);
    s3 = _mm256_mul_epu32(r3, five);
    s4 = _mm256_mul_epu32(r4, five);
    CRYPT_POLY_MUL(__m256i, _mm256_add_epi64, _mm256_mul_epu32, _mm256_srli_epi64, _mm256_and_si256, _mm256_slli_epi64)
    const __m256i limbs[5] = {h0, h1, h2, h3, h4};
    u64 sums[5];
    for (int i = 0; i < 5; ++i) {
        alignas(32) u64 lane[4];
        _mm256_store_si256(reinterpret_cast<__m256i*>(lane), limbs[i]);
        sums[i] = lane[0] + lane[1] + lane[2] + lane[3];
    }
    polyFold(h, sums);
    secureClear(power, sizeof power);
    return groups * kLanes;
}

CRYPT_AVX512 std::size_t blocks8(u32* h, const u32* r, const u8* data, std::size_t count) noexcept
{
    constexpr int kLanes = 8;
    const std::size_t groups = count / kLanes;
    u32 power[kLanes][5];
    std::memcpy(power[0], r, sizeof power[0]);
    for (int i = 1; i < kLanes; ++i) {
        std::memcpy(power[i], power[i - 1], sizeof power[i]);
        polyMul(power[i], r);
    }
    const __m512i mask = _mm512_set1_epi64(kMask26), highBit = _mm512_set1_epi64(1 << 24);
    __m512i h0 = _mm512_maskz_set1_epi64(1, h[0]), h1 = _mm512_maskz_set1_epi64(1, h[1]),
            h2 = _mm512_maskz_set1_epi64(1, h[2]), h3 = _mm512_maskz_set1_epi64(1, h[3]),
            h4 = _mm512_maskz_set1_epi64(1, h[4]);
    const u32* last = power[kLanes - 1];
    __m512i r0 = _mm512_set1_epi64(last[0]), r1 = _mm512_set1_epi64(last[1]), r2 = _mm512_set1_epi64(last[2]),
            r3 = _mm512_set1_epi64(last[3]), r4 = _mm512_set1_epi64(last[4]);
    const __m512i five = _mm512_set1_epi64(5);
    __m512i s1 = _mm512_mul_epu32(r1, five), s2 = _mm512_mul_epu32(r2, five), s3 = _mm512_mul_epu32(r3, five),
            s4 = _mm512_mul_epu32(r4, five);
    const __m512i evens = _mm512_setr_epi64(0, 2, 4, 6, 8, 10, 12, 14), odds = _mm512_setr_epi64(1, 3, 5, 7, 9, 11, 13, 15);
    for (std::size_t group = 0; group < groups; ++group, data += 128) {
        if (group)
            CRYPT_POLY_MUL(__m512i, _mm512_add_epi64, _mm512_mul_epu32, _mm512_srli_epi64, _mm512_and_si512,
                           _mm512_slli_epi64)
        const __m512i a = _mm512_loadu_si512(data), b = _mm512_loadu_si512(data + 64);
        const __m512i low = _mm512_permutex2var_epi64(a, evens, b), high = _mm512_permutex2var_epi64(a, odds, b);
        CRYPT_POLY_ADD_MESSAGE(_mm512_add_epi64, _mm512_and_si512, _mm512_or_si512, _mm512_srli_epi64, _mm512_slli_epi64)
    }
#define CRYPT_POWERS(i)                                                                                             \
    _mm512_setr_epi64(power[7][i], power[6][i], power[5][i], power[4][i], power[3][i], power[2][i], power[1][i], power[0][i])
    r0 = CRYPT_POWERS(0);
    r1 = CRYPT_POWERS(1);
    r2 = CRYPT_POWERS(2);
    r3 = CRYPT_POWERS(3);
    r4 = CRYPT_POWERS(4);
#undef CRYPT_POWERS
    s1 = _mm512_mul_epu32(r1, five);
    s2 = _mm512_mul_epu32(r2, five);
    s3 = _mm512_mul_epu32(r3, five);
    s4 = _mm512_mul_epu32(r4, five);
    CRYPT_POLY_MUL(__m512i, _mm512_add_epi64, _mm512_mul_epu32, _mm512_srli_epi64, _mm512_and_si512, _mm512_slli_epi64)
    const u64 sums[5] = {u64(_mm512_reduce_add_epi64(h0)), u64(_mm512_reduce_add_epi64(h1)),
                         u64(_mm512_reduce_add_epi64(h2)), u64(_mm512_reduce_add_epi64(h3)),
                         u64(_mm512_reduce_add_epi64(h4))};
    polyFold(h, sums);
    secureClear(power, sizeof power);
    return groups * kLanes;
}

}  // namespace

std::size_t polyBlocksWide(u32* h, const u32* r, const u8* data, std::size_t count) noexcept
{
    // Below these sizes the powers of r cost more than the lanes save.
    if (count >= 32 && wideLevel() == WideLevel::Avx512)
        return blocks8(h, r, data, count);
    if (count >= 12 && wideLevel() != WideLevel::None)
        return blocks4(h, r, data, count);
    return 0;
}

}  // namespace crypto::detail

#endif
