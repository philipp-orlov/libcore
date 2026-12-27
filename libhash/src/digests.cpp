// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "hash/digests.hpp"

#include <cstring>

#if defined(__x86_64__) || defined(_M_X64)
#define HASH_SHA_NI 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

namespace hash {

namespace {

inline std::uint32_t rotr32(std::uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
inline std::uint32_t rotl32(std::uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
inline std::uint64_t rotr64(std::uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }
inline std::uint64_t rotl64(std::uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }

inline std::uint32_t loadBe32(const std::uint8_t* p)
{
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3];
}
inline std::uint64_t loadBe64(const std::uint8_t* p) { return (std::uint64_t(loadBe32(p)) << 32) | loadBe32(p + 4); }
inline std::uint32_t loadLe32(const std::uint8_t* p)
{
    return p[0] | (std::uint32_t(p[1]) << 8) | (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}
inline std::uint64_t loadLe64(const std::uint8_t* p) { return loadLe32(p) | (std::uint64_t(loadLe32(p + 4)) << 32); }
inline void storeBe32(std::uint8_t* p, std::uint32_t v)
{
    p[0] = std::uint8_t(v >> 24);
    p[1] = std::uint8_t(v >> 16);
    p[2] = std::uint8_t(v >> 8);
    p[3] = std::uint8_t(v);
}
inline void storeBe64(std::uint8_t* p, std::uint64_t v)
{
    storeBe32(p, std::uint32_t(v >> 32));
    storeBe32(p + 4, std::uint32_t(v));
}
inline void storeLe32(std::uint8_t* p, std::uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        p[i] = std::uint8_t(v >> (8 * i));
}
inline void storeLe64(std::uint8_t* p, std::uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        p[i] = std::uint8_t(v >> (8 * i));
}

/// The update of a Merkle-Damgard digest: whole blocks go to `compress`, the rest waits in `pending`.
template <std::size_t Block, class Compress>
void feed(std::uint8_t* pending, std::uint64_t& bytes, const void* data, std::size_t size, Compress compress)
{
    if (size == 0)
        return;  // `data` can be null then, and memcpy must not get a null pointer
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::size_t have = std::size_t(bytes % Block);
    bytes += size;
    if (have) {
        const std::size_t n = size < Block - have ? size : Block - have;
        std::memcpy(pending + have, p, n);
        p += n;
        size -= n;
        have += n;
        if (have < Block)
            return;
        compress(pending);
    }
    for (; size >= Block; p += Block, size -= Block)
        compress(p);
    if (size)
        std::memcpy(pending, p, size);
}

void sha1Compress(std::uint32_t* s, const std::uint8_t* block) noexcept
{
    std::uint32_t w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = loadBe32(block + 4 * i);
    for (int i = 16; i < 80; ++i)
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    std::uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];
    for (int i = 0; i < 80; ++i) {
        const std::uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
        const std::uint32_t k = i < 20 ? 0x5a827999u : i < 40 ? 0x6ed9eba1u : i < 60 ? 0x8f1bbcdcu : 0xca62c1d6u;
        const std::uint32_t t = rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = t;
    }
    s[0] += a;
    s[1] += b;
    s[2] += c;
    s[3] += d;
    s[4] += e;
}

#ifdef HASH_SHA_NI
bool hasShaInstructions() noexcept
{
#if defined(_MSC_VER)
    int r[4];
    __cpuid(r, 0);
    if (r[0] < 7)
        return false;
    __cpuidex(r, 7, 0);
    const bool sha = (r[1] >> 29) & 1;
    __cpuid(r, 1);
    return sha && ((r[2] >> 19) & 1) && ((r[2] >> 9) & 1);  // and SSE4.1 and SSSE3
#else
    unsigned a, b, c, d;
    if (__get_cpuid_max(0, nullptr) < 7)
        return false;
    __cpuid_count(7, 0, a, b, c, d);
    const bool sha = (b >> 29) & 1;
    __cpuid(1, a, b, c, d);
    return sha && ((c >> 19) & 1) && ((c >> 9) & 1);
#endif
}

/// SHA-1 on whole blocks with the SHA instructions (Intel's sequence: four rounds for each sha1rnds4).
#if !defined(_MSC_VER) || defined(__clang__)
__attribute__((target("sha,sse4.1,ssse3")))
#endif
void sha1Blocks(std::uint32_t* state, const std::uint8_t* data, std::size_t blocks) noexcept
{
    const __m128i mask = _mm_set_epi64x(0x0001020304050607LL, 0x08090a0b0c0d0e0fLL);
    __m128i abcd = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(state)), 0x1b);
    __m128i e0 = _mm_set_epi32(int(state[4]), 0, 0, 0), e1;
    for (; blocks; --blocks, data += 64) {
        const __m128i abcdSave = abcd, e0Save = e0;
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(data)), mask);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 16)), mask);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 32)), mask);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 48)), mask);
        // Rounds 0-15: the message words as they are.
        e0 = _mm_add_epi32(e0, m0);
        e1 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
        e1 = _mm_sha1nexte_epu32(e1, m1);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
        m0 = _mm_sha1msg1_epu32(m0, m1);
        e0 = _mm_sha1nexte_epu32(e0, m2);
        e1 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
        m1 = _mm_sha1msg1_epu32(m1, m2);
        m0 = _mm_xor_si128(m0, m2);
        e1 = _mm_sha1nexte_epu32(e1, m3);
        e0 = abcd;
        m0 = _mm_sha1msg2_epu32(m0, m3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
        m2 = _mm_sha1msg1_epu32(m2, m3);
        m1 = _mm_xor_si128(m1, m3);
        // Rounds 16-71: four rounds a step, the message words in turn, the function every 20 rounds.
        e0 = _mm_sha1nexte_epu32(e0, m0);
        e1 = abcd;
        m1 = _mm_sha1msg2_epu32(m1, m0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
        m3 = _mm_sha1msg1_epu32(m3, m0);
        m2 = _mm_xor_si128(m2, m0);
        e1 = _mm_sha1nexte_epu32(e1, m1);
        e0 = abcd;
        m2 = _mm_sha1msg2_epu32(m2, m1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
        m0 = _mm_sha1msg1_epu32(m0, m1);
        m3 = _mm_xor_si128(m3, m1);
        e0 = _mm_sha1nexte_epu32(e0, m2);
        e1 = abcd;
        m3 = _mm_sha1msg2_epu32(m3, m2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
        m1 = _mm_sha1msg1_epu32(m1, m2);
        m0 = _mm_xor_si128(m0, m2);
        e1 = _mm_sha1nexte_epu32(e1, m3);
        e0 = abcd;
        m0 = _mm_sha1msg2_epu32(m0, m3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
        m2 = _mm_sha1msg1_epu32(m2, m3);
        m1 = _mm_xor_si128(m1, m3);
        e0 = _mm_sha1nexte_epu32(e0, m0);
        e1 = abcd;
        m1 = _mm_sha1msg2_epu32(m1, m0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 1);
        m3 = _mm_sha1msg1_epu32(m3, m0);
        m2 = _mm_xor_si128(m2, m0);
        e1 = _mm_sha1nexte_epu32(e1, m1);
        e0 = abcd;
        m2 = _mm_sha1msg2_epu32(m2, m1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 1);
        m0 = _mm_sha1msg1_epu32(m0, m1);
        m3 = _mm_xor_si128(m3, m1);
        e0 = _mm_sha1nexte_epu32(e0, m2);
        e1 = abcd;
        m3 = _mm_sha1msg2_epu32(m3, m2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
        m1 = _mm_sha1msg1_epu32(m1, m2);
        m0 = _mm_xor_si128(m0, m2);
        e1 = _mm_sha1nexte_epu32(e1, m3);
        e0 = abcd;
        m0 = _mm_sha1msg2_epu32(m0, m3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
        m2 = _mm_sha1msg1_epu32(m2, m3);
        m1 = _mm_xor_si128(m1, m3);
        e0 = _mm_sha1nexte_epu32(e0, m0);
        e1 = abcd;
        m1 = _mm_sha1msg2_epu32(m1, m0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
        m3 = _mm_sha1msg1_epu32(m3, m0);
        m2 = _mm_xor_si128(m2, m0);
        e1 = _mm_sha1nexte_epu32(e1, m1);
        e0 = abcd;
        m2 = _mm_sha1msg2_epu32(m2, m1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 2);
        m0 = _mm_sha1msg1_epu32(m0, m1);
        m3 = _mm_xor_si128(m3, m1);
        e0 = _mm_sha1nexte_epu32(e0, m2);
        e1 = abcd;
        m3 = _mm_sha1msg2_epu32(m3, m2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 2);
        m1 = _mm_sha1msg1_epu32(m1, m2);
        m0 = _mm_xor_si128(m0, m2);
        e1 = _mm_sha1nexte_epu32(e1, m3);
        e0 = abcd;
        m0 = _mm_sha1msg2_epu32(m0, m3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
        m2 = _mm_sha1msg1_epu32(m2, m3);
        m1 = _mm_xor_si128(m1, m3);
        e0 = _mm_sha1nexte_epu32(e0, m0);
        e1 = abcd;
        m1 = _mm_sha1msg2_epu32(m1, m0);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);
        m3 = _mm_sha1msg1_epu32(m3, m0);
        m2 = _mm_xor_si128(m2, m0);
        e1 = _mm_sha1nexte_epu32(e1, m1);
        e0 = abcd;
        m2 = _mm_sha1msg2_epu32(m2, m1);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
        m3 = _mm_xor_si128(m3, m1);
        // Rounds 72-79.
        e0 = _mm_sha1nexte_epu32(e0, m2);
        e1 = abcd;
        m3 = _mm_sha1msg2_epu32(m3, m2);
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);
        e1 = _mm_sha1nexte_epu32(e1, m3);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
        e0 = _mm_sha1nexte_epu32(e0, e0Save);
        abcd = _mm_add_epi32(abcd, abcdSave);
    }
    _mm_storeu_si128(reinterpret_cast<__m128i*>(state), _mm_shuffle_epi32(abcd, 0x1b));
    state[4] = std::uint32_t(_mm_extract_epi32(e0, 3));
}
#endif

/// SHA-1 on whole blocks: the SHA instructions when the processor has them.
void sha1Run(std::uint32_t* state, const std::uint8_t* data, std::size_t blocks) noexcept
{
#ifdef HASH_SHA_NI
    static const bool sha = hasShaInstructions();
    if (sha) {
        sha1Blocks(state, data, blocks);
        return;
    }
#endif
    for (; blocks; --blocks, data += 64)
        sha1Compress(state, data);
}

const std::uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

const std::uint64_t kSha512K[80] = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
    0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
    0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
};

const std::uint32_t kSha256Iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
const std::uint32_t kSha224Iv[8] = {0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4};

void sha256Compress(std::uint32_t* s, const std::uint8_t* block) noexcept
{
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = loadBe32(block + 4 * i);
    for (int i = 16; i < 64; ++i) {
        const std::uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const std::uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int i = 0; i < 64; ++i) {
        const std::uint32_t t1 = h + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + ((e & f) ^ (~e & g)) + kSha256K[i] + w[i];
        const std::uint32_t t2 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s[0] += a;
    s[1] += b;
    s[2] += c;
    s[3] += d;
    s[4] += e;
    s[5] += f;
    s[6] += g;
    s[7] += h;
}

void sha512Compress(std::uint64_t* s, const std::uint8_t* block) noexcept
{
    std::uint64_t w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = loadBe64(block + 8 * i);
    for (int i = 16; i < 80; ++i) {
        const std::uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        const std::uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::uint64_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int i = 0; i < 80; ++i) {
        const std::uint64_t t1 = h + (rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)) + ((e & f) ^ (~e & g)) + kSha512K[i] + w[i];
        const std::uint64_t t2 = (rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s[0] += a;
    s[1] += b;
    s[2] += c;
    s[3] += d;
    s[4] += e;
    s[5] += f;
    s[6] += g;
    s[7] += h;
}

}  // namespace

void Sha1::update(const void* data, std::size_t size) noexcept
{
    const auto* p = static_cast<const std::uint8_t*>(data);
    const std::size_t have = std::size_t(bytes_ % 64);
    bytes_ += size;
    if (have) {
        const std::size_t n = size < 64 - have ? size : 64 - have;
        std::memcpy(pending_ + have, p, n);
        p += n;
        size -= n;
        if (have + n < 64)
            return;
        sha1Run(state_, pending_, 1);
    }
    sha1Run(state_, p, size / 64);
    p += size / 64 * 64;
    if (size % 64)
        std::memcpy(pending_, p, size % 64);
}

void Sha1::finish(std::uint8_t* out) noexcept
{
    std::size_t have = std::size_t(bytes_ % 64);
    pending_[have++] = 0x80;
    if (have > 56) {
        std::memset(pending_ + have, 0, 64 - have);
        sha1Run(state_, pending_, 1);
        have = 0;
    }
    std::memset(pending_ + have, 0, 56 - have);
    storeBe64(pending_ + 56, bytes_ * 8);
    sha1Run(state_, pending_, 1);
    for (int i = 0; i < 5; ++i)
        storeBe32(out + 4 * i, state_[i]);
}

Sha256::Sha256(std::size_t digestBytes) noexcept : digest_(digestBytes == 28 ? 28 : 32)
{
    std::memcpy(state_, digest_ == 28 ? kSha224Iv : kSha256Iv, sizeof state_);
}

void Sha256::update(const void* data, std::size_t size) noexcept
{
    feed<64>(pending_, bytes_, data, size, [this](const std::uint8_t* b) { sha256Compress(state_, b); });
}

void Sha256::finish(std::uint8_t* out) noexcept
{
    const std::uint64_t bits = bytes_ * 8;
    std::size_t have = std::size_t(bytes_ % 64);
    pending_[have++] = 0x80;
    if (have > 56) {
        std::memset(pending_ + have, 0, 64 - have);
        sha256Compress(state_, pending_);
        have = 0;
    }
    std::memset(pending_ + have, 0, 56 - have);
    storeBe64(pending_ + 56, bits);
    sha256Compress(state_, pending_);
    std::uint8_t full[32];
    for (int i = 0; i < 8; ++i)
        storeBe32(full + 4 * i, state_[i]);
    std::memcpy(out, full, digest_);
}

Sha512::Sha512(std::size_t digestBytes) noexcept : digest_(digestBytes)
{
    static const std::uint64_t k512[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                                          0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};
    static const std::uint64_t k384[8] = {0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
                                          0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4};
    static const std::uint64_t k256[8] = {0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
                                          0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2};
    static const std::uint64_t k224[8] = {0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
                                          0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1};
    const std::uint64_t* iv = digest_ == 48 ? k384 : digest_ == 32 ? k256 : digest_ == 28 ? k224 : k512;
    if (iv == k512)
        digest_ = 64;
    std::memcpy(state_, iv, sizeof state_);
}

void Sha512::update(const void* data, std::size_t size) noexcept
{
    feed<128>(pending_, bytes_, data, size, [this](const std::uint8_t* b) { sha512Compress(state_, b); });
}

void Sha512::finish(std::uint8_t* out) noexcept
{
    std::size_t have = std::size_t(bytes_ % 128);
    pending_[have++] = 0x80;
    if (have > 112) {
        std::memset(pending_ + have, 0, 128 - have);
        sha512Compress(state_, pending_);
        have = 0;
    }
    std::memset(pending_ + have, 0, 112 - have);
    storeBe64(pending_ + 112, bytes_ >> 61);
    storeBe64(pending_ + 120, bytes_ << 3);
    sha512Compress(state_, pending_);
    std::uint8_t full[64];
    for (int i = 0; i < 8; ++i)
        storeBe64(full + 8 * i, state_[i]);
    std::memcpy(out, full, digest_);
}

namespace {

void keccakF(std::uint64_t* st) noexcept
{
    static const std::uint64_t kRound[24] = {
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
        0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
        0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    };
    static const int kRotate[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    static const int kLane[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
    std::uint64_t bc[5];
    for (int round = 0; round < 24; ++round) {
        for (int i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; ++i) {
            const std::uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5)
                st[j + i] ^= t;
        }
        std::uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            const int j = kLane[i];
            const std::uint64_t next = st[j];
            st[j] = rotl64(t, kRotate[i]);
            t = next;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i)
                bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i)
                st[j + i] ^= ~bc[(i + 1) % 5] & bc[(i + 2) % 5];
        }
        st[0] ^= kRound[round];
    }
}

/// Byte `i` of the state as the sponge sees it (lanes little-endian).
inline void xorByte(std::uint64_t* st, std::size_t i, std::uint8_t b) { st[i / 8] ^= std::uint64_t(b) << (8 * (i % 8)); }

}  // namespace

void Keccak::update(const void* data, std::size_t size) noexcept
{
    const auto* p = static_cast<const std::uint8_t*>(data);
    // Whole lanes at once when the position is at a lane's start.
    while (size) {
        if (at_ % 8 == 0 && size >= 8 && at_ + 8 <= rate_) {
            state_[at_ / 8] ^= loadLe64(p);
            at_ += 8;
            p += 8;
            size -= 8;
        } else {
            xorByte(state_, at_++, *p++);
            --size;
        }
        if (at_ == rate_) {
            keccakF(state_);
            at_ = 0;
        }
    }
}

void Keccak::finish(std::uint8_t* out, std::size_t size) noexcept
{
    xorByte(state_, at_, pad_);
    xorByte(state_, rate_ - 1, 0x80);
    keccakF(state_);
    for (std::size_t i = 0;; ++i) {
        if (i == size)
            break;
        if (i && i % rate_ == 0)
            keccakF(state_);
        out[i] = std::uint8_t(state_[(i % rate_) / 8] >> (8 * (i % 8)));
    }
}

namespace {

const std::uint8_t kSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

const std::uint64_t kBlake2bIv[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                                     0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};

}  // namespace

Blake2b::Blake2b(std::size_t digestBytes) noexcept : digest_(digestBytes)
{
    std::memcpy(h_, kBlake2bIv, sizeof h_);
    h_[0] ^= 0x01010000u ^ digest_;
}

void Blake2b::compress(const std::uint8_t* block, bool last) noexcept
{
    std::uint64_t m[16], v[16];
    for (int i = 0; i < 16; ++i)
        m[i] = loadLe64(block + 8 * i);
    for (int i = 0; i < 8; ++i) {
        v[i] = h_[i];
        v[i + 8] = kBlake2bIv[i];
    }
    v[12] ^= count_[0];
    v[13] ^= count_[1];
    if (last)
        v[14] = ~v[14];
    auto g = [&](int a, int b, int c, int d, std::uint64_t x, std::uint64_t y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr64(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr64(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr64(v[b] ^ v[c], 63);
    };
    for (int r = 0; r < 12; ++r) {
        const std::uint8_t* s = kSigma[r];
        g(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; ++i)
        h_[i] ^= v[i] ^ v[i + 8];
}

void Blake2b::update(const void* data, std::size_t size) noexcept
{
    const auto* p = static_cast<const std::uint8_t*>(data);
    while (size) {
        // A full buffer is compressed only when more input comes: the last block is compressed as the last.
        if (filled_ == 128) {
            count_[0] += 128;
            count_[1] += count_[0] < 128;
            compress(buffer_, false);
            filled_ = 0;
        }
        const std::size_t n = size < 128 - filled_ ? size : 128 - filled_;
        std::memcpy(buffer_ + filled_, p, n);
        filled_ += n;
        p += n;
        size -= n;
    }
}

void Blake2b::finish(std::uint8_t* out) noexcept
{
    count_[0] += filled_;
    count_[1] += count_[0] < filled_;
    std::memset(buffer_ + filled_, 0, 128 - filled_);
    compress(buffer_, true);
    std::uint8_t full[64];
    for (int i = 0; i < 8; ++i)
        storeLe64(full + 8 * i, h_[i]);
    std::memcpy(out, full, digest_);
}

Blake2s::Blake2s(std::size_t digestBytes) noexcept : digest_(digestBytes)
{
    std::memcpy(h_, kSha256Iv, sizeof h_);
    h_[0] ^= 0x01010000u ^ std::uint32_t(digest_);
}

Blake2s::Blake2s(const void* key, std::size_t keyBytes, std::size_t digestBytes) noexcept : Blake2s(digestBytes)
{
    h_[0] ^= std::uint32_t(keyBytes) << 8;
    if (keyBytes) {
        // The key is a first block of its own.
        std::memset(buffer_, 0, sizeof buffer_);
        std::memcpy(buffer_, key, keyBytes);
        filled_ = sizeof buffer_;
    }
}

void Blake2s::compress(const std::uint8_t* block, bool last) noexcept
{
    std::uint32_t m[16], v[16];
    for (int i = 0; i < 16; ++i)
        m[i] = loadLe32(block + 4 * i);
    for (int i = 0; i < 8; ++i) {
        v[i] = h_[i];
        v[i + 8] = kSha256Iv[i];
    }
    v[12] ^= count_[0];
    v[13] ^= count_[1];
    if (last)
        v[14] = ~v[14];
    auto g = [&](int a, int b, int c, int d, std::uint32_t x, std::uint32_t y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr32(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr32(v[b] ^ v[c], 12);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr32(v[d] ^ v[a], 8);
        v[c] = v[c] + v[d];
        v[b] = rotr32(v[b] ^ v[c], 7);
    };
    for (int r = 0; r < 10; ++r) {
        const std::uint8_t* s = kSigma[r];
        g(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; ++i)
        h_[i] ^= v[i] ^ v[i + 8];
}

void Blake2s::update(const void* data, std::size_t size) noexcept
{
    const auto* p = static_cast<const std::uint8_t*>(data);
    while (size) {
        if (filled_ == 64) {
            count_[0] += 64;
            count_[1] += count_[0] < 64;
            compress(buffer_, false);
            filled_ = 0;
        }
        const std::size_t n = size < 64 - filled_ ? size : 64 - filled_;
        std::memcpy(buffer_ + filled_, p, n);
        filled_ += n;
        p += n;
        size -= n;
    }
}

void Blake2s::finish(std::uint8_t* out) noexcept
{
    count_[0] += std::uint32_t(filled_);
    count_[1] += count_[0] < filled_;
    std::memset(buffer_ + filled_, 0, 64 - filled_);
    compress(buffer_, true);
    std::uint8_t full[32];
    for (int i = 0; i < 8; ++i)
        storeLe32(full + 4 * i, h_[i]);
    std::memcpy(out, full, digest_);
}

namespace {

void ripemd160Compress(std::uint32_t* h, const std::uint8_t* block) noexcept
{
    static const std::uint8_t kR[80] = {0, 1,  2,  3,  4,  5,  6,  7, 8,  9,  10, 11, 12, 13, 14, 15, 7,  4,  13, 1,
                                        10, 6, 15, 3,  12, 0,  9,  5, 2,  14, 11, 8,  3,  10, 14, 4,  9,  15, 8,  1,
                                        2,  7, 0,  6,  13, 11, 5,  12, 1, 9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15,
                                        14, 5, 6,  2,  4,  0,  5,  9,  7, 12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13};
    static const std::uint8_t kRr[80] = {5,  14, 7,  0,  9, 2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12, 6,  11, 3,  7,
                                         0,  13, 5,  10, 14, 15, 8, 12, 4,  9,  1,  2,  15, 5,  1,  3,  7,  14, 6,  9,
                                         11, 8,  12, 2,  10, 0,  4, 13, 8,  6,  4,  1,  3,  11, 15, 0,  5,  12, 2,  13,
                                         9,  7,  10, 14, 12, 15, 10, 4, 1,  5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11};
    static const std::uint8_t kS[80] = {11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,  7,  6,  8,  13,
                                        11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12, 11, 13, 6,  7,  14, 9,  13, 15,
                                        14, 8,  13, 6,  5,  12, 7,  5,  11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,
                                        8,  6,  5,  12, 9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6};
    static const std::uint8_t kSr[80] = {8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,  9,  13, 15, 7,
                                         12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11, 9,  7,  15, 11, 8,  6,  6,  14,
                                         12, 13, 5,  14, 13, 13, 7,  5,  15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,
                                         12, 5,  15, 8,  8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11};
    static const std::uint32_t kK[5] = {0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e};
    static const std::uint32_t kKr[5] = {0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000};
    auto f = [](int j, std::uint32_t x, std::uint32_t y, std::uint32_t z) -> std::uint32_t {
        switch (j / 16) {
        case 0: return x ^ y ^ z;
        case 1: return (x & y) | (~x & z);
        case 2: return (x | ~y) ^ z;
        case 3: return (x & z) | (y & ~z);
        default: return x ^ (y | ~z);
        }
    };
    std::uint32_t x[16];
    for (int i = 0; i < 16; ++i)
        x[i] = loadLe32(block + 4 * i);
    std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    std::uint32_t ar = h[0], br = h[1], cr = h[2], dr = h[3], er = h[4];
    for (int j = 0; j < 80; ++j) {
        std::uint32_t t = rotl32(a + f(j, b, c, d) + x[kR[j]] + kK[j / 16], kS[j]) + e;
        a = e;
        e = d;
        d = rotl32(c, 10);
        c = b;
        b = t;
        t = rotl32(ar + f(79 - j, br, cr, dr) + x[kRr[j]] + kKr[j / 16], kSr[j]) + er;
        ar = er;
        er = dr;
        dr = rotl32(cr, 10);
        cr = br;
        br = t;
    }
    const std::uint32_t t = h[1] + c + dr;
    h[1] = h[2] + d + er;
    h[2] = h[3] + e + ar;
    h[3] = h[4] + a + br;
    h[4] = h[0] + b + cr;
    h[0] = t;
}

}  // namespace

void Ripemd160::update(const void* data, std::size_t size) noexcept
{
    feed<64>(pending_, bytes_, data, size, [this](const std::uint8_t* b) { ripemd160Compress(state_, b); });
}

void Ripemd160::finish(std::uint8_t* out) noexcept
{
    std::size_t have = std::size_t(bytes_ % 64);
    pending_[have++] = 0x80;
    if (have > 56) {
        std::memset(pending_ + have, 0, 64 - have);
        ripemd160Compress(state_, pending_);
        have = 0;
    }
    std::memset(pending_ + have, 0, 56 - have);
    storeLe64(pending_ + 56, bytes_ * 8);
    ripemd160Compress(state_, pending_);
    for (int i = 0; i < 5; ++i)
        storeLe32(out + 4 * i, state_[i]);
}

}  // namespace hash
