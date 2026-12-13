// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/mlkem.hpp"

#include <cstring>

#include "crypt/random.hpp"
#include "crypt_internal.hpp"
#include "hash/digests.hpp"

namespace crypto {

namespace {

using detail::u32;
using detail::u64;
using detail::u8;
using u16 = std::uint16_t;

constexpr u32 kQ = 3329;
constexpr int kRank = 3;                    // k of ML-KEM-768
constexpr unsigned kBitsU = 10, kBitsV = 4;  // d_u and d_v
constexpr std::size_t kPolyBytes = 384;      // 256 numbers of 12 bits
constexpr std::size_t kPkeSecretBytes = kRank * kPolyBytes;
constexpr std::size_t kCipherUBytes = kRank * 32 * kBitsU;

/// A polynomial: 256 numbers modulo q, each less than q.
struct Poly
{
    u16 c[256];
};
struct Vec
{
    Poly p[kRank];
};

// ---- the tables of the number-theoretic transform (calculated by the compiler; the data is public)

constexpr u32 powerOf17(unsigned exponent)
{
    u32 result = 1;
    for (unsigned i = 0; i < exponent; ++i)
        result = result * 17 % kQ;
    return result;
}

constexpr unsigned reverse7(unsigned v)
{
    unsigned out = 0;
    for (int bit = 0; bit < 7; ++bit)
        out |= ((v >> bit) & 1) << (6 - bit);
    return out;
}

struct Tables
{
    u16 zeta[128];   // 17^BitRev7(i)
    u16 gamma[128];  // 17^(2 BitRev7(i) + 1)
};

constexpr Tables makeTables()
{
    Tables t{};
    for (unsigned i = 0; i < 128; ++i) {
        t.zeta[i] = static_cast<u16>(powerOf17(reverse7(i)));
        t.gamma[i] = static_cast<u16>(powerOf17(2 * reverse7(i) + 1));
    }
    return t;
}

constexpr Tables kTables = makeTables();

// ---- arithmetic modulo q, with no division and no branch

/// `x` - q when `x` is q or more. `x` is less than 2 q.
BASE_ALWAYS_INLINE u32 subtractQ(u32 x) noexcept
{
    const u32 t = x - kQ;
    return t + (static_cast<u32>(detail::maskFromBit(t >> 31)) & kQ);
}

/// `x` modulo q for `x` less than 2^24. 5039 is 2^24 / q without its fraction, so the estimate of the quotient is
/// the quotient or one less.
BASE_ALWAYS_INLINE u32 reduce(u32 x) noexcept
{
    const u32 quotient = static_cast<u32>((static_cast<u64>(x) * 5039) >> 24);
    return subtractQ(x - quotient * kQ);
}

BASE_ALWAYS_INLINE u32 add(u32 a, u32 b) noexcept { return subtractQ(a + b); }
BASE_ALWAYS_INLINE u32 subtract(u32 a, u32 b) noexcept { return subtractQ(a + kQ - b); }
/// `a` and `b` are less than 4096.
BASE_ALWAYS_INLINE u32 multiply(u32 a, u32 b) noexcept { return reduce(a * b); }

/// Compress_d of FIPS 203: (2^d / q) x, rounded, modulo 2^d.
BASE_ALWAYS_INLINE u32 compress(u32 x, unsigned bits) noexcept
{
    const u32 n = (x << bits) + (kQ - 1) / 2;
    u32 quotient = static_cast<u32>((static_cast<u64>(n) * 5039) >> 24);
    const u32 rest = n - quotient * kQ - kQ;  // negative when the estimate is the quotient
    quotient += 1 - (rest >> 31);
    return quotient & ((1u << bits) - 1);
}

/// Decompress_d of FIPS 203: (q / 2^d) y, rounded.
BASE_ALWAYS_INLINE u32 decompress(u32 y, unsigned bits) noexcept { return (y * kQ + (1u << (bits - 1))) >> bits; }

void addTo(Poly& f, const Poly& g) noexcept
{
    for (int i = 0; i < 256; ++i)
        f.c[i] = static_cast<u16>(add(f.c[i], g.c[i]));
}

/// Algorithm 9 of FIPS 203.
void ntt(Poly& f) noexcept
{
    int at = 1;
    for (int length = 128; length >= 2; length /= 2) {
        for (int start = 0; start < 256; start += 2 * length) {
            const u32 zeta = kTables.zeta[at++];
            for (int j = start; j < start + length; ++j) {
                const u32 t = multiply(zeta, f.c[j + length]);
                f.c[j + length] = static_cast<u16>(subtract(f.c[j], t));
                f.c[j] = static_cast<u16>(add(f.c[j], t));
            }
        }
    }
}

/// Algorithm 10 of FIPS 203.
void inverseNtt(Poly& f) noexcept
{
    int at = 127;
    for (int length = 2; length <= 128; length *= 2) {
        for (int start = 0; start < 256; start += 2 * length) {
            const u32 zeta = kTables.zeta[at--];
            for (int j = start; j < start + length; ++j) {
                const u32 t = f.c[j];
                f.c[j] = static_cast<u16>(add(t, f.c[j + length]));
                f.c[j + length] = static_cast<u16>(multiply(zeta, subtract(f.c[j + length], t)));
            }
        }
    }
    for (int i = 0; i < 256; ++i)
        f.c[i] = static_cast<u16>(multiply(f.c[i], 3303));  // 3303 is 1 / 128 modulo q
}

/// Adds the product of `f` and `g` in the transform domain to `sum` (algorithm 11 of FIPS 203).
void addProduct(Poly& sum, const Poly& f, const Poly& g) noexcept
{
    for (int i = 0; i < 128; ++i) {
        const u32 a0 = f.c[2 * i], a1 = f.c[2 * i + 1], b0 = g.c[2 * i], b1 = g.c[2 * i + 1];
        const u32 c0 = add(multiply(a0, b0), multiply(multiply(a1, b1), kTables.gamma[i]));
        const u32 c1 = add(multiply(a0, b1), multiply(a1, b0));
        sum.c[2 * i] = static_cast<u16>(add(sum.c[2 * i], c0));
        sum.c[2 * i + 1] = static_cast<u16>(add(sum.c[2 * i + 1], c1));
    }
}

// ---- bytes

/// ByteEncode_d: each number as `bits` bits, the lowest bit first.
void encode(u8* out, const Poly& f, unsigned bits) noexcept
{
    u32 pending = 0;
    unsigned count = 0;
    for (int i = 0; i < 256; ++i) {
        pending |= static_cast<u32>(f.c[i]) << count;
        for (count += bits; count >= 8; count -= 8) {
            *out++ = static_cast<u8>(pending);
            pending >>= 8;
        }
    }
}

/// ByteDecode_d. With 12 bits a number can be q or more.
void decode(Poly& f, const u8* in, unsigned bits) noexcept
{
    u32 pending = 0;
    unsigned count = 0;
    for (int i = 0; i < 256; ++i) {
        for (; count < bits; count += 8)
            pending |= static_cast<u32>(*in++) << count;
        f.c[i] = static_cast<u16>(pending & ((1u << bits) - 1));
        pending >>= bits;
        count -= bits;
    }
}

void encodeCompressed(u8* out, const Poly& f, unsigned bits) noexcept
{
    Poly small;
    for (int i = 0; i < 256; ++i)
        small.c[i] = static_cast<u16>(compress(f.c[i], bits));
    encode(out, small, bits);
    secureClear(&small, sizeof small);
}

void decodeCompressed(Poly& f, const u8* in, unsigned bits) noexcept
{
    decode(f, in, bits);
    for (int i = 0; i < 256; ++i)
        f.c[i] = static_cast<u16>(decompress(f.c[i], bits));
}

// ---- samples

/// An entry of the matrix from the public seed (algorithm 7 of FIPS 203, SHAKE128). 280 samples at most: false when
/// they do not give 256 numbers. The data is public. The function is not inline: the constant-time test has a
/// suppression with its name, because the public seed of a new key comes from the secret seed.
BASE_NOINLINE bool sampleMatrix(Poly& f, const u8* rho, u8 first, u8 second) noexcept
{
    u8 stream[840];
    hash::Keccak xof = hash::Keccak::shake(128);
    xof.update(rho, 32);
    const u8 index[2] = {first, second};
    xof.update(index, 2);
    xof.finish(stream, sizeof stream);
    int count = 0;
    for (std::size_t at = 0; at < sizeof stream && count < 256; at += 3) {
        const u32 d1 = stream[at] | (static_cast<u32>(stream[at + 1] & 15) << 8);
        const u32 d2 = (stream[at + 1] >> 4) | (static_cast<u32>(stream[at + 2]) << 4);
        if (d1 < kQ)
            f.c[count++] = static_cast<u16>(d1);
        if (d2 < kQ && count < 256)
            f.c[count++] = static_cast<u16>(d2);
    }
    return count == 256;
}

/// A polynomial with small numbers from a secret seed (algorithm 8 of FIPS 203 with eta 2, and PRF: SHAKE256).
void sampleSmall(Poly& f, const u8* seed, u8 nonce) noexcept
{
    u8 stream[128];
    hash::Keccak prf = hash::Keccak::shake(256);
    prf.update(seed, 32);
    prf.update(&nonce, 1);
    prf.finish(stream, sizeof stream);
    for (int i = 0; i < 256; ++i) {
        const u32 bits = stream[i / 2] >> (4 * (i & 1));
        const u32 x = (bits & 1) + ((bits >> 1) & 1), y = ((bits >> 2) & 1) + ((bits >> 3) & 1);
        f.c[i] = static_cast<u16>(subtractQ(x + kQ - y));
    }
    secureClear(stream, sizeof stream);
    secureClear(&prf, sizeof prf);
}

void sha3(u8* out, std::size_t digestBytes, const u8* a, std::size_t aSize, const u8* b, std::size_t bSize) noexcept
{
    hash::Keccak h = hash::Keccak::sha3(digestBytes);
    h.update(a, aSize);
    h.update(b, bSize);
    h.finish(out);
    secureClear(&h, sizeof h);
}

// ---- the public-key encryption (K-PKE of FIPS 203)

/// Algorithm 13. `secretKey` gets 1152 bytes.
bool pkeKey(u8* publicKey, u8* secretKey, const u8* d) noexcept
{
    u8 seeds[64];  // rho, then sigma
    const u8 rank = kRank;
    sha3(seeds, 64, d, 32, &rank, 1);
    Vec s, e;
    for (int i = 0; i < kRank; ++i) {
        sampleSmall(s.p[i], seeds + 32, static_cast<u8>(i));
        sampleSmall(e.p[i], seeds + 32, static_cast<u8>(kRank + i));
        ntt(s.p[i]);
        ntt(e.p[i]);
    }
    bool ok = true;
    for (int i = 0; i < kRank; ++i) {
        Poly t = e.p[i], entry;
        for (int j = 0; j < kRank; ++j) {
            ok &= sampleMatrix(entry, seeds, static_cast<u8>(j), static_cast<u8>(i));
            addProduct(t, entry, s.p[j]);
        }
        encode(publicKey + i * kPolyBytes, t, 12);
        encode(secretKey + i * kPolyBytes, s.p[i], 12);
    }
    std::memcpy(publicKey + kRank * kPolyBytes, seeds, 32);
    secureClear(seeds, sizeof seeds);
    secureClear(&s, sizeof s);
    secureClear(&e, sizeof e);
    return ok;
}

/// Algorithm 14. `randomness` has 32 bytes. False also when the public key has a number that is not less than q.
bool pkeEncrypt(u8* cipher, const u8* publicKey, const u8* message, const u8* randomness) noexcept
{
    const u8* rho = publicKey + kRank * kPolyBytes;
    Vec t, y;
    u32 tooLarge = 0;
    for (int i = 0; i < kRank; ++i) {
        decode(t.p[i], publicKey + i * kPolyBytes, 12);
        for (int n = 0; n < 256; ++n)
            tooLarge |= (kQ - 1 - static_cast<u32>(t.p[i].c[n])) >> 31;  // the public key is public
        sampleSmall(y.p[i], randomness, static_cast<u8>(i));
        ntt(y.p[i]);
    }
    if (tooLarge) {
        secureClear(&y, sizeof y);
        return false;
    }
    bool ok = true;
    Poly sum, noise, entry;
    for (int i = 0; i < kRank; ++i) {
        std::memset(&sum, 0, sizeof sum);
        for (int j = 0; j < kRank; ++j) {
            ok &= sampleMatrix(entry, rho, static_cast<u8>(i), static_cast<u8>(j));  // the transposed matrix
            addProduct(sum, entry, y.p[j]);
        }
        inverseNtt(sum);
        sampleSmall(noise, randomness, static_cast<u8>(kRank + i));
        addTo(sum, noise);
        encodeCompressed(cipher + i * 32 * kBitsU, sum, kBitsU);
    }
    std::memset(&sum, 0, sizeof sum);
    for (int i = 0; i < kRank; ++i)
        addProduct(sum, t.p[i], y.p[i]);
    inverseNtt(sum);
    sampleSmall(noise, randomness, 2 * kRank);
    addTo(sum, noise);
    for (int i = 0; i < 256; ++i) {
        // A message bit 1 is the number 1665: Decompress_1.
        const u32 bit = (message[i / 8] >> (i % 8)) & 1;
        sum.c[i] = static_cast<u16>(add(sum.c[i], static_cast<u32>(detail::maskFromBit(bit)) & ((kQ + 1) / 2)));
    }
    encodeCompressed(cipher + kCipherUBytes, sum, kBitsV);
    secureClear(&y, sizeof y);
    secureClear(&sum, sizeof sum);
    secureClear(&noise, sizeof noise);
    return ok;
}

/// Algorithm 15.
void pkeDecrypt(u8* message, const u8* secretKey, const u8* cipher) noexcept
{
    Poly sum, u, s;
    std::memset(&sum, 0, sizeof sum);
    for (int i = 0; i < kRank; ++i) {
        decodeCompressed(u, cipher + i * 32 * kBitsU, kBitsU);
        ntt(u);
        decode(s, secretKey + i * kPolyBytes, 12);
        for (int n = 0; n < 256; ++n)
            s.c[n] = static_cast<u16>(subtractQ(s.c[n]));  // a secret key that is not correct can have q or more
        addProduct(sum, s, u);
    }
    inverseNtt(sum);
    Poly v;
    decodeCompressed(v, cipher + kCipherUBytes, kBitsV);
    std::memset(message, 0, kMlkemMessageBytes);
    for (int i = 0; i < 256; ++i)
        message[i / 8] |= static_cast<u8>(compress(subtract(v.c[i], sum.c[i]), 1) << (i % 8));
    secureClear(&sum, sizeof sum);
    secureClear(&s, sizeof s);
    secureClear(&u, sizeof u);
    secureClear(&v, sizeof v);
}

}  // namespace

bool mlkem768KeyFromSeed(std::uint8_t* publicKey, std::uint8_t* secretKey, const std::uint8_t* seed) noexcept
{
    const bool ok = pkeKey(publicKey, secretKey, seed);
    std::memcpy(secretKey + kPkeSecretBytes, publicKey, kMlkem768PublicBytes);
    sha3(secretKey + kPkeSecretBytes + kMlkem768PublicBytes, 32, publicKey, kMlkem768PublicBytes, nullptr, 0);
    std::memcpy(secretKey + kPkeSecretBytes + kMlkem768PublicBytes + 32, seed + 32, 32);
    return ok;
}

bool mlkem768Generate(std::uint8_t* publicKey, std::uint8_t* secretKey) noexcept
{
    u8 seed[kMlkemSeedBytes];
    randomBytes(seed, sizeof seed);
    const bool ok = mlkem768KeyFromSeed(publicKey, secretKey, seed);
    secureClear(seed, sizeof seed);
    return ok;
}

bool mlkem768EncapsulateWith(std::uint8_t* cipher, std::uint8_t* shared, const std::uint8_t* publicKey,
                             const std::uint8_t* message) noexcept
{
    u8 keyHash[32], both[64];  // both: the shared secret, then the randomness
    sha3(keyHash, 32, publicKey, kMlkem768PublicBytes, nullptr, 0);
    sha3(both, 64, message, kMlkemMessageBytes, keyHash, 32);
    const bool ok = pkeEncrypt(cipher, publicKey, message, both + 32);
    if (ok)
        std::memcpy(shared, both, kMlkemSharedBytes);
    secureClear(both, sizeof both);
    return ok;
}

bool mlkem768Encapsulate(std::uint8_t* cipher, std::uint8_t* shared, const std::uint8_t* publicKey) noexcept
{
    u8 message[kMlkemMessageBytes];
    randomBytes(message, sizeof message);
    const bool ok = mlkem768EncapsulateWith(cipher, shared, publicKey, message);
    secureClear(message, sizeof message);
    return ok;
}

bool mlkem768Decapsulate(std::uint8_t* shared, const std::uint8_t* secretKey, const std::uint8_t* cipher) noexcept
{
    const u8* publicKey = secretKey + kPkeSecretBytes;
    const u8* keyHash = publicKey + kMlkem768PublicBytes;
    const u8* z = keyHash + 32;
    u8 hash[32];
    sha3(hash, 32, publicKey, kMlkem768PublicBytes, nullptr, 0);
    if (!equalConstantTime(hash, keyHash, 32))
        return false;  // the two are public

    u8 message[kMlkemMessageBytes], both[64], rejected[kMlkemSharedBytes], again[kMlkem768CipherBytes];
    pkeDecrypt(message, secretKey, cipher);
    sha3(both, 64, message, sizeof message, keyHash, 32);
    hash::Keccak j = hash::Keccak::shake(256);
    j.update(z, 32);
    j.update(cipher, kMlkem768CipherBytes);
    j.finish(rejected, sizeof rejected);
    const bool ok = pkeEncrypt(again, publicKey, message, both + 32);
    // The secret of the message when the ciphertext is the one that the message gives, else the secret of z.
    const u8 same = static_cast<u8>(detail::maskFromBit(static_cast<u64>(equalConstantTime(again, cipher, sizeof again))));
    for (std::size_t i = 0; i < kMlkemSharedBytes; ++i)
        shared[i] = static_cast<u8>((both[i] & same) | (rejected[i] & static_cast<u8>(~same)));
    secureClear(&j, sizeof j);
    secureClear(message, sizeof message);
    secureClear(both, sizeof both);
    secureClear(rejected, sizeof rejected);
    secureClear(again, sizeof again);
    return ok;
}

}  // namespace crypto
