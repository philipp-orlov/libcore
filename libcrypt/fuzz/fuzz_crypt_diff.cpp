// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The differential fuzzer: libcrypt against OpenSSL. The first input byte selects the primitive; the other bytes are
// keys and data. The two libraries must give the same bytes and the same verdict; a difference aborts.
// OpenSSL is the oracle of this test only. The library does not link it.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "crypt/chacha.hpp"
#include "crypt/ed25519.hpp"
#include "crypt/hmac.hpp"
#include "crypt/x25519.hpp"
#include "hash/digests.hpp"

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

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0)
        return 0;
    const Input in{data + 1, size - 1};
    switch (data[0] % 5) {
        case 0: x25519(in); break;
        case 1: ed25519(in); break;
        case 2: chachaPoly(in); break;
        case 3: chachaPieces(in); break;
        case 4: hmac(in); break;
    }
    return 0;
}
