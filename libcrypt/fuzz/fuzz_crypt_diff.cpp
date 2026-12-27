// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The differential fuzzer: libcrypt against OpenSSL. The first input byte selects the primitive; the other bytes are
// keys and data. The two libraries must give the same bytes and the same verdict; a difference aborts.
// OpenSSL is the oracle of this test only. The library does not link it.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define OPENSSL_SUPPRESS_DEPRECATED  // the EC_KEY functions take a key and a digest as plain numbers
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include "crypt/aes.hpp"
#include "crypt/bignum.hpp"
#include "crypt/chacha.hpp"
#include "crypt/ed25519.hpp"
#include "crypt/hkdf.hpp"
#include "crypt/hmac.hpp"
#include "crypt/nacl_box.hpp"
#include "crypt/p256.hpp"
#include "crypt/rsa.hpp"
#include "crypt/x25519.hpp"
#include "hash/digests.hpp"
#include "../src/chacha_x86.hpp"
#ifdef CRYPT_FUZZ_SODIUM
#include <sodium.h>
#endif

namespace {

using Bytes = std::vector<std::uint8_t>;

[[noreturn]] void differ(const char* what)
{
    std::fprintf(stderr, "libcrypt and OpenSSL differ: %s\n", what);
    std::abort();
}

void same(const std::uint8_t* a, const std::uint8_t* b, std::size_t size, const char* what)
{
    if (size && std::memcmp(a, b, size) != 0)
        differ(what);
}

/// The input, read from its start. A read past the end gives zeros.
struct Input
{
    const std::uint8_t* data;
    std::size_t size;
    void take(std::uint8_t* out, std::size_t count)
    {
        const std::size_t n = count < size ? count : size;
        if (count)
            std::memset(out, 0, count);
        if (n)
            std::memcpy(out, data, n);
        data += n;
        size -= n;
    }
    std::uint8_t byte()
    {
        std::uint8_t b;
        take(&b, 1);
        return b;
    }
    Bytes bytes(std::size_t count)
    {
        Bytes out(count < size ? count : size);
        take(out.data(), out.size());
        return out;
    }
};

void x25519(Input in)
{
    std::uint8_t privateKey[32], peer[32], ours[32], theirs[32];
    in.take(privateKey, 32);
    in.take(peer, 32);
    const bool ok = crypto::x25519(ours, privateKey, peer);

    EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, privateKey, 32);
    EVP_PKEY* peerKey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer, 32);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, nullptr);
    std::size_t length = 32;
    // OpenSSL fails for the all-zero secret, as libcrypt does.
    const bool theirOk = EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peerKey) == 1 &&
                         EVP_PKEY_derive(ctx, theirs, &length) == 1;
    if (ok != theirOk)
        differ("X25519 verdict");
    if (ok)
        same(ours, theirs, 32, "X25519 secret");

    std::uint8_t ourPublic[32], theirPublic[32];
    crypto::x25519Public(ourPublic, privateKey);
    length = 32;
    EVP_PKEY_get_raw_public_key(key, theirPublic, &length);
    same(ourPublic, theirPublic, 32, "X25519 public key");
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peerKey);
    EVP_PKEY_free(key);
}

bool opensslVerify(const std::uint8_t* publicKey, const Bytes& message, const std::uint8_t* signature)
{
    EVP_PKEY* key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, publicKey, 32);
    if (!key)
        return false;
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    const bool ok = EVP_DigestVerifyInit(md, nullptr, nullptr, nullptr, key) == 1 &&
                    EVP_DigestVerify(md, signature, 64, message.data(), message.size()) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return ok;
}

void ed25519(Input in)
{
    std::uint8_t seed[32], theirPublic[32], ours[64], theirs[64];
    in.take(seed, 32);
    // Two bytes select one bit of the public key, the signature or the message to change before the verification.
    const std::size_t flipAt = in.byte() | (std::size_t(in.byte()) << 8);
    const std::uint8_t flipBit = in.byte();
    Bytes message = in.bytes(in.size);

    const crypto::Ed25519Key key(seed);
    key.sign(ours, message.data(), message.size());

    EVP_PKEY* theirKey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed, 32);
    std::size_t length = 32;
    EVP_PKEY_get_raw_public_key(theirKey, theirPublic, &length);
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    length = 64;
    EVP_DigestSignInit(md, nullptr, nullptr, nullptr, theirKey);
    EVP_DigestSign(md, theirs, &length, message.data(), message.size());
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(theirKey);
    same(key.publicKey(), theirPublic, 32, "Ed25519 public key");
    same(ours, theirs, 64, "Ed25519 signature");
    if (!crypto::ed25519Verify(theirPublic, message.data(), message.size(), theirs))
        differ("Ed25519 does not verify a good signature");

    const std::size_t total = 32 + 64 + message.size();
    const std::size_t at = flipAt % total;
    const std::uint8_t mask = std::uint8_t(flipBit ? flipBit : 1);
    (at < 32 ? theirPublic[at] : at < 96 ? theirs[at - 32] : message[at - 96]) ^= mask;
    const bool ok = crypto::ed25519Verify(theirPublic, message.data(), message.size(), theirs);
    if (ok != opensslVerify(theirPublic, message, theirs))
        differ("Ed25519 verdict for a changed input");
}

void chachaPoly(Input in)
{
    std::uint8_t key[32], nonce[12], ourTag[16], theirTag[16];
    in.take(key, 32);
    in.take(nonce, 12);
    const Bytes associated = in.bytes(in.byte());
    const Bytes message = in.bytes(in.size);
    Bytes ours(message.size() + 1), theirs(message.size() + 1), back(message.size() + 1);
    crypto::chachaPolySeal(ours.data(), ourTag, key, nonce, associated.data(), associated.size(), message.data(),
                           message.size());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int n = 0;
    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, key, nonce);
    EVP_EncryptUpdate(ctx, nullptr, &n, associated.data(), int(associated.size()));
    EVP_EncryptUpdate(ctx, theirs.data(), &n, message.data(), int(message.size()));
    EVP_EncryptFinal_ex(ctx, theirs.data() + n, &n);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, theirTag);
    EVP_CIPHER_CTX_free(ctx);
    same(ours.data(), theirs.data(), message.size(), "ChaCha20-Poly1305 ciphertext");
    same(ourTag, theirTag, 16, "ChaCha20-Poly1305 tag");
    if (!crypto::chachaPolyOpen(back.data(), key, nonce, associated.data(), associated.size(), theirs.data(),
                                message.size(), theirTag))
        differ("ChaCha20-Poly1305 does not open");
    same(back.data(), message.data(), message.size(), "ChaCha20-Poly1305 plaintext");
}

void chachaPieces(Input in)
{
    // The stream in pieces: the first bytes of the data are the piece sizes.
    std::uint8_t key[32], iv[16];
    in.take(key, 32);
    in.take(iv, 16);  // OpenSSL: 4 counter bytes, then the 12 nonce bytes
    const Bytes sizes = in.bytes(8);
    const Bytes message = in.bytes(in.size);
    Bytes ours(message.size() + 1), theirs(message.size() + 1);
    crypto::ChaCha20 stream(key, iv + 4, std::uint32_t(iv[0]) | (std::uint32_t(iv[1]) << 8) |
                                             (std::uint32_t(iv[2]) << 16) | (std::uint32_t(iv[3]) << 24));
    crypto::Poly1305 mac(key);
    std::size_t at = 0;
    for (std::size_t i = 0; at < message.size(); ++i) {
        std::size_t piece = sizes.empty() ? 1 : sizes[i % sizes.size()] % 80 + 1;
        if (piece > message.size() - at)
            piece = message.size() - at;
        stream.crypt(ours.data() + at, message.data() + at, piece);
        mac.update(message.data() + at, piece);
        at += piece;
    }
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int n = 0;
    EVP_EncryptInit_ex(ctx, EVP_chacha20(), nullptr, key, iv);
    EVP_EncryptUpdate(ctx, theirs.data(), &n, message.data(), int(message.size()));
    EVP_CIPHER_CTX_free(ctx);
    same(ours.data(), theirs.data(), message.size(), "ChaCha20 stream");

    std::uint8_t ourTag[16], theirTag[16];
    mac.finish(ourTag);
    EVP_MAC* poly = EVP_MAC_fetch(nullptr, "POLY1305", nullptr);
    EVP_MAC_CTX* macCtx = EVP_MAC_CTX_new(poly);
    std::size_t length = 16;
    EVP_MAC_init(macCtx, key, 32, nullptr);
    EVP_MAC_update(macCtx, message.data(), message.size());
    EVP_MAC_final(macCtx, theirTag, &length, 16);
    EVP_MAC_CTX_free(macCtx);
    EVP_MAC_free(poly);
    same(ourTag, theirTag, 16, "Poly1305 tag");
}

void hmac(Input in)
{
    const Bytes key = in.bytes(in.byte() + std::size_t(in.byte() & 1) * 256);
    const Bytes message = in.bytes(in.size);
    std::uint8_t ours[64], theirs[64];
    unsigned length = 0;
    static const std::uint8_t kNoKey = 0;
    const std::uint8_t* theirKey = key.empty() ? &kNoKey : key.data();  // OpenSSL does not take a null key

    crypto::Hmac<hash::Sha256> mac256(key.data(), key.size());
    mac256.update(message.data(), message.size());
    mac256.finish(ours);
    HMAC(EVP_sha256(), theirKey, int(key.size()), message.data(), message.size(), theirs, &length);
    same(ours, theirs, 32, "HMAC-SHA-256");

    crypto::Hmac<hash::Sha512> mac512(key.data(), key.size());
    mac512.update(message.data(), message.size());
    mac512.finish(ours);
    HMAC(EVP_sha512(), theirKey, int(key.size()), message.data(), message.size(), theirs, &length);
    same(ours, theirs, 64, "HMAC-SHA-512");
}

void aesGcm(Input in)
{
    if (!crypto::aesAvailable())
        return;
    const std::size_t keyBytes = (in.byte() & 1) ? 32 : 16;
    std::uint8_t key[32], nonce[12], ourTag[16], theirTag[16];
    in.take(key, keyBytes);
    in.take(nonce, 12);
    const Bytes associated = in.bytes(in.byte() % 40);
    const std::uint8_t change = in.byte();
    const Bytes message = in.bytes(in.size);
    Bytes ours(message.size() + 1), theirs(message.size() + 16), opened(message.size() + 1);

    const crypto::AesGcm gcm(key, keyBytes);
    gcm.seal(ours.data(), ourTag, nonce, associated.data(), associated.size(), message.data(), message.size());
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int length = 0;
    EVP_EncryptInit_ex(ctx, keyBytes == 32 ? EVP_aes_256_gcm() : EVP_aes_128_gcm(), nullptr, key, nonce);
    if (!associated.empty())
        EVP_EncryptUpdate(ctx, nullptr, &length, associated.data(), int(associated.size()));
    if (!message.empty())
        EVP_EncryptUpdate(ctx, theirs.data(), &length, message.data(), int(message.size()));
    EVP_EncryptFinal_ex(ctx, theirs.data() + message.size(), &length);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, theirTag);
    EVP_CIPHER_CTX_free(ctx);
    same(ours.data(), theirs.data(), message.size(), "AES-GCM ciphertext");
    same(ourTag, theirTag, 16, "AES-GCM tag");

    // A changed tag must fail; the tag of OpenSSL must open.
    theirTag[change % 16] ^= std::uint8_t(change >> 4);
    const bool ok = gcm.open(opened.data(), nonce, associated.data(), associated.size(), theirs.data(), message.size(), theirTag);
    if (ok != ((change >> 4) == 0))
        differ("AES-GCM verdict");
    if (ok)
        same(opened.data(), message.data(), message.size(), "AES-GCM plaintext");
}

void bigNumbers(Input in)
{
    const Bytes modulus = in.bytes(1 + in.byte() % 80), a = in.bytes(in.byte() % 81), b = in.bytes(in.byte() % 81);
    const Bytes exponent = in.bytes(in.byte() % 12);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* n = BN_bin2bn(modulus.data(), int(modulus.size()), nullptr);
    BIGNUM* x = BN_bin2bn(a.data(), int(a.size()), nullptr);
    BIGNUM* y = BN_bin2bn(b.data(), int(b.size()), nullptr);
    BIGNUM* e = BN_bin2bn(exponent.data(), int(exponent.size()), nullptr);
    BIGNUM* r = BN_new();
    BIGNUM* three = BN_new();
    BN_set_word(three, 3);

    crypto::BigModulus m;
    crypto::BigNumber ourX, ourY, out;
    const bool ok = m.set(modulus.data(), modulus.size());
    if (ok != (BN_is_odd(n) && BN_cmp(n, three) >= 0))
        differ("modulus verdict");
    if (ok) {
        if (m.bits() != std::size_t(BN_num_bits(n)))
            differ("modulus bits");
        const bool okX = m.read(ourX, a.data(), a.size()), okY = m.read(ourY, b.data(), b.size());
        if (okX != (BN_cmp(x, n) < 0) || okY != (BN_cmp(y, n) < 0))
            differ("residue verdict");
        if (okX && okY) {
            std::uint8_t ours[80], theirs[80];
            const int size = int(m.bytes());
            const auto check = [&](const char* what) {
                m.write(ours, out);
                BN_bn2binpad(r, theirs, size);
                same(ours, theirs, std::size_t(size), what);
            };
            m.add(out, ourX, ourY);
            BN_mod_add(r, x, y, n, ctx);
            check("modular sum");
            m.subtract(out, ourX, ourY);
            BN_mod_sub(r, x, y, n, ctx);
            check("modular difference");
            m.multiply(out, ourX, ourY);
            BN_mod_mul(r, x, y, n, ctx);
            check("modular product");
            m.power(out, ourX, exponent.data(), exponent.size());
            BN_mod_exp(r, x, e, n, ctx);
            check("modular power");
        }
    }
    BN_free(three);
    BN_free(r);
    BN_free(e);
    BN_free(y);
    BN_free(x);
    BN_free(n);
    BN_CTX_free(ctx);
}

void p256(Input in)
{
    // OpenSSL makes a key from input bytes and signs. Then input bytes change the key, r and s, or replace them.
    std::uint8_t scalar[32], publicKey[65], r[32], s[32], digest[32];
    in.take(scalar, 32);
    const std::uint8_t mode = in.byte(), where = in.byte(), mask = in.byte();
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP* group = EC_KEY_get0_group(key);
    BIGNUM* d = BN_bin2bn(scalar, 32, nullptr);
    EC_POINT* point = EC_POINT_new(group);
    ECDSA_SIG* signature = nullptr;
    if (!BN_is_zero(d) && BN_cmp(d, EC_GROUP_get0_order(group)) < 0 && EC_POINT_mul(group, point, d, nullptr, nullptr, nullptr) == 1) {
        EC_KEY_set_private_key(key, d);
        EC_KEY_set_public_key(key, point);
        EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, publicKey, 65, nullptr);
        if (mode & 1)
            in.take(r, 32);
        if (mode & 2)
            in.take(s, 32);
        const Bytes message = in.bytes(in.size);
        SHA256(message.data(), message.size(), digest);
        signature = ECDSA_do_sign(digest, 32, key);
        if (!(mode & 1))
            BN_bn2binpad(ECDSA_SIG_get0_r(signature), r, 32);
        if (!(mode & 2))
            BN_bn2binpad(ECDSA_SIG_get0_s(signature), s, 32);
        switch ((mode >> 2) % 4) {
            case 1: publicKey[1 + where % 64] ^= mask; break;
            case 2: r[where % 32] ^= mask; break;
            case 3: s[where % 32] ^= mask; break;
        }
        const bool ours = crypto::p256Verify(publicKey, message.data(), message.size(), r, 32, s, 32);

        EC_KEY* theirKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        EC_POINT* theirPoint = EC_POINT_new(group);
        ECDSA_SIG* theirSignature = ECDSA_SIG_new();
        ECDSA_SIG_set0(theirSignature, BN_bin2bn(r, 32, nullptr), BN_bin2bn(s, 32, nullptr));
        const bool theirs = EC_POINT_oct2point(group, theirPoint, publicKey, 65, nullptr) == 1 &&
                            EC_KEY_set_public_key(theirKey, theirPoint) == 1 &&
                            ECDSA_do_verify(digest, 32, theirSignature, theirKey) == 1;
        if (ours != theirs)
            differ("P-256 verdict");
        ECDSA_SIG_free(theirSignature);
        EC_POINT_free(theirPoint);
        EC_KEY_free(theirKey);
    }
    ECDSA_SIG_free(signature);
    EC_POINT_free(point);
    BN_free(d);
    EC_KEY_free(key);
}

void rsa(Input in)
{
    // One key for the process. OpenSSL signs; then input bytes change the signature or the message.
    static EVP_PKEY* key = EVP_RSA_gen(2048);
    static Bytes modulus, exponent;
    if (modulus.empty()) {
        BIGNUM *n = nullptr, *e = nullptr;
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n);
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e);
        modulus.resize(std::size_t(BN_num_bytes(n)));
        exponent.resize(std::size_t(BN_num_bytes(e)));
        BN_bn2bin(n, modulus.data());
        BN_bn2bin(e, exponent.data());
        BN_free(n);
        BN_free(e);
    }
    const std::uint8_t mode = in.byte(), where = in.byte(), mask = in.byte();
    const bool sha512 = mode & 1;
    Bytes message = in.bytes(in.size);
    std::uint8_t signature[256];
    std::size_t length = sizeof signature;
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, nullptr, sha512 ? EVP_sha512() : EVP_sha256(), nullptr, key);
    EVP_DigestSign(md, signature, &length, message.data(), message.size());
    EVP_MD_CTX_free(md);
    switch ((mode >> 1) % 4) {
        case 1: signature[where] ^= mask; break;
        case 2: message.push_back(mask); break;
        case 3: signature[where] = mask; break;
    }
    const bool ours = crypto::rsaVerify(modulus.data(), modulus.size(), exponent.data(), exponent.size(),
                                        sha512 ? crypto::RsaDigest::Sha512 : crypto::RsaDigest::Sha256, message.data(),
                                        message.size(), signature, sizeof signature);
    md = EVP_MD_CTX_new();
    const bool theirs = EVP_DigestVerifyInit(md, nullptr, sha512 ? EVP_sha512() : EVP_sha256(), nullptr, key) == 1 &&
                        EVP_DigestVerify(md, signature, sizeof signature, message.data(), message.size()) == 1;
    EVP_MD_CTX_free(md);
    if (ours != theirs)
        differ("RSA verdict");
}

}  // namespace

void blake2s(Input in)
{
    const std::size_t digestBytes = in.byte() % 32 + 1, keyBytes = in.byte() % 33, piece = in.byte() % 200 + 1;
    std::uint8_t key[32], ours[32], theirs[32];
    in.take(key, 32);
    const Bytes message = in.bytes(in.size);
    hash::Blake2s h = keyBytes ? hash::Blake2s(key, keyBytes, digestBytes) : hash::Blake2s(digestBytes);
    for (std::size_t at = 0; at < message.size(); at += piece)
        h.update(message.data() + at, std::min(piece, message.size() - at));
    h.finish(ours);
    if (!keyBytes) {
        if (digestBytes != 32)
            return;
        EVP_Digest(message.data(), message.size(), theirs, nullptr, EVP_blake2s256(), nullptr);
    } else {
        EVP_MAC* mac = EVP_MAC_fetch(nullptr, "BLAKE2SMAC", nullptr);
        EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
        std::size_t size = digestBytes, length = 0;
        const OSSL_PARAM parameters[] = {OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size), OSSL_PARAM_construct_end()};
        EVP_MAC_init(ctx, key, keyBytes, parameters);
        EVP_MAC_update(ctx, message.data(), message.size());
        EVP_MAC_final(ctx, theirs, &length, sizeof theirs);
        EVP_MAC_CTX_free(ctx);
        EVP_MAC_free(mac);
    }
    same(ours, theirs, digestBytes, "BLAKE2s");
}

/// The HKDF of WireGuard and Noise is over HMAC-BLAKE2s, which OpenSSL has as a digest of 32 bytes.
template <class Digest>
void hkdfWith(Input in, const EVP_MD* md)
{
    const Bytes salt = in.bytes(in.byte()), info = in.bytes(in.byte()), input = in.bytes(in.size);
    std::uint8_t ours[4][32], theirs[128];
    std::uint8_t* const outputs[] = {ours[0], ours[1], ours[2], ours[3]};
    crypto::hkdf<Digest>(outputs, 4, salt.data(), salt.size(), input.data(), input.size(), info.data(), info.size());
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    std::size_t length = sizeof theirs;
    static const std::uint8_t none = 0;
    const auto at = [](const Bytes& b) { return b.empty() ? &none : b.data(); };
    if (EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_CTX_set_hkdf_md(ctx, md) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, at(salt), int(salt.size())) == 1 && !input.empty() &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx, at(input), int(input.size())) == 1 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx, at(info), int(info.size())) == 1 && EVP_PKEY_derive(ctx, theirs, &length) == 1)
        for (int i = 0; i < 4; ++i)
            same(ours[i], theirs + 32 * i, 32, "HKDF");
    EVP_PKEY_CTX_free(ctx);
}

#ifdef CRYPT_FUZZ_SODIUM
/// OpenSSL has neither of these: libsodium is the oracle.
void xchacha(Input in)
{
    std::uint8_t key[32], nonce[24], ourTag[16];
    in.take(key, 32);
    in.take(nonce, 24);
    const Bytes associated = in.bytes(in.byte());
    const Bytes message = in.bytes(in.size);
    Bytes ours(message.size() + 1), theirs(message.size() + 16);
    crypto::xchachaPolySeal(ours.data(), ourTag, key, nonce, associated.data(), associated.size(), message.data(), message.size());
    crypto_aead_xchacha20poly1305_ietf_encrypt(theirs.data(), nullptr, message.data(), message.size(), associated.data(),
                                               associated.size(), nullptr, nonce, key);
    same(ours.data(), theirs.data(), message.size(), "XChaCha20-Poly1305 ciphertext");
    same(ourTag, theirs.data() + message.size(), 16, "XChaCha20-Poly1305 tag");
    if (!crypto::xchachaPolyOpen(ours.data(), key, nonce, associated.data(), associated.size(), theirs.data(), message.size(), ourTag))
        differ("XChaCha20-Poly1305 does not open");
    same(ours.data(), message.data(), message.size(), "XChaCha20-Poly1305 plaintext");
}

void box(Input in)
{
    std::uint8_t mine[32], other[32], peer[32], nonce[24], ourKey[32], theirKey[32];
    in.take(mine, 32);
    in.take(other, 32);
    in.take(nonce, 24);
    const std::uint8_t flip = in.byte();
    if (in.byte() & 1)
        std::memcpy(peer, other, 32);  // any 32 bytes as a public key
    else
        crypto::x25519Public(peer, other);
    const bool ok = crypto::boxSharedKey(ourKey, mine, peer);
    if (ok != (crypto_box_beforenm(theirKey, peer, mine) == 0))
        differ("box key verdict");
    if (!ok)
        return;
    same(ourKey, theirKey, 32, "box key");
    const Bytes message = in.bytes(in.size);
    Bytes ours(message.size() + 16), theirs(message.size() + 16), back(message.size() + 1);
    crypto::boxSeal(ours.data(), message.data(), message.size(), nonce, ourKey);
    crypto_box_easy_afternm(theirs.data(), message.data(), message.size(), nonce, theirKey);
    same(ours.data(), theirs.data(), ours.size(), "box");
    if (flip)
        theirs[flip % theirs.size()] ^= flip;
    if (crypto::boxOpen(back.data(), theirs.data(), theirs.size(), nonce, ourKey) == (flip != 0))
        differ("box verdict");
    if (!flip)
        same(back.data(), message.data(), message.size(), "box plaintext");
}
#endif

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0)
        return 0;
    const Input in{data + 1, size - 1};
#ifdef CRYPT_X86_WIDE
    crypto::detail::limitWideLevel(crypto::detail::WideLevel((data[0] >> 4) % 3));
#endif
    switch (data[0] & 15) {
        case 0: x25519(in); break;
        case 1: ed25519(in); break;
        case 2: chachaPoly(in); break;
        case 3: chachaPieces(in); break;
        case 4: hmac(in); break;
        case 5: aesGcm(in); break;
        case 6: bigNumbers(in); break;
        case 7: p256(in); break;
        case 8: rsa(in); break;
        case 9: blake2s(in); break;
        case 10: hkdfWith<hash::Blake2s>(in, EVP_blake2s256()); break;
        case 11: hkdfWith<hash::Sha256>(in, EVP_sha256()); break;
#ifdef CRYPT_FUZZ_SODIUM
        case 12: xchacha(in); break;
        case 13: box(in); break;
#endif
        default: chachaPoly(in); break;
    }
    return 0;
}
