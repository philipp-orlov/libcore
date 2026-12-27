// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The constant-time test (the ctgrind method). Each secret is marked as undefined for Valgrind's memcheck. Memcheck
// then reports each branch and each memory address that depends on a secret. Run under
//   valgrind --error-exitcode=1 crypt_test_consttime
// A result becomes public (defined) before the test looks at it. Without Valgrind the program only runs the code.
#include <cstdint>
#include <vector>
#include <cstring>

#include <valgrind/memcheck.h>

#include "crypt/chacha.hpp"
#include "crypt/ed25519.hpp"
#include "crypt/hkdf.hpp"
#include "crypt/hmac.hpp"
#include "crypt/nacl_box.hpp"
#include "crypt/mlkem.hpp"
#include "crypt/random.hpp"
#include "crypt/x25519.hpp"
#include "hash/digests.hpp"
#include "mini_test.hpp"

namespace {

template <class T, std::size_t N>
void secret(T (&bytes)[N])
{
    crypto::randomBytes(bytes, sizeof bytes);
    VALGRIND_MAKE_MEM_UNDEFINED(bytes, sizeof bytes);
}

template <class T>
void makePublic(T& value)
{
    VALGRIND_MAKE_MEM_DEFINED(&value, sizeof value);
}

}  // namespace

TEST(x25519)
{
    std::uint8_t privateKey[32], publicKey[32], peer[32], shared[32];
    crypto::randomBytes(peer, sizeof peer);
    secret(privateKey);
    crypto::x25519Public(publicKey, privateKey);
    bool ok = crypto::x25519(shared, privateKey, peer);
    makePublic(ok);
    makePublic(publicKey);
    makePublic(shared);
    CHECK(ok);
}

TEST(ed25519Sign)
{
    std::uint8_t seed[32], message[200], signature[64];
    crypto::randomBytes(message, sizeof message);
    secret(seed);
    crypto::Ed25519Key key(seed);
    // The public key is public, but the object keeps it beside its secrets: tell memcheck.
    VALGRIND_MAKE_MEM_DEFINED(key.publicKey(), 32);
    key.sign(signature, message, sizeof message);
    makePublic(signature);
    CHECK(crypto::ed25519Verify(key.publicKey(), message, sizeof message, signature));
}

TEST(chachaPoly)
{
    std::uint8_t key[32], sshKey[64], nonce[12] = {1, 2, 3}, data[300], out[300 + 16], tag[16];
    crypto::randomBytes(data, sizeof data);
    secret(key);
    secret(sshKey);
    VALGRIND_MAKE_MEM_UNDEFINED(data, sizeof data);  // the plaintext is secret too

    crypto::chachaPolySeal(out, tag, key, nonce, nonce, sizeof nonce, data, sizeof data);
    crypto::Poly1305 mac(key);
    mac.update(data, 100);
    mac.update(data + 100, 77);
    mac.finish(tag);

    const crypto::SshChaChaPoly cipher(sshKey);
    cipher.seal(out, data, sizeof data, 7);
    std::uint8_t length[4];
    cipher.cryptLength(length, out, 7);
    makePublic(out);
    makePublic(tag);
    makePublic(length);
}

TEST(whatWireGuardAndDiscoDo)
{
    // Long enough for all of the vector code (AVX2: Valgrind has no AVX-512).
    std::vector<std::uint8_t> data(3000), out(3000 + 16);
    std::uint8_t key[32], shared[32], nonce[24] = {1, 2, 3}, tag[16], digest[32], a[32], b[32], c[32];
    crypto::randomBytes(data.data(), data.size());
    secret(key);
    VALGRIND_MAKE_MEM_UNDEFINED(data.data(), data.size());
    crypto::chachaPolySeal(out.data(), tag, key, nonce, nullptr, 0, data.data(), data.size());
    makePublic(tag);
    VALGRIND_MAKE_MEM_DEFINED(out.data(), out.size());
    std::vector<std::uint8_t> back(data.size());
    bool good = crypto::chachaPolyOpen(back.data(), key, nonce, nullptr, 0, out.data(), data.size(), tag);
    makePublic(good);
    CHECK(good);
    crypto::xchachaPolySeal(out.data(), tag, key, nonce, nonce, sizeof nonce, data.data(), data.size());

    secret(shared);
    crypto::boxSeal(out.data(), data.data(), data.size(), nonce, shared);
    VALGRIND_MAKE_MEM_DEFINED(out.data(), out.size());
    good = crypto::boxOpen(back.data(), out.data(), out.size(), nonce, shared);
    makePublic(good);
    CHECK(good);

    hash::Blake2s mac(key, sizeof key, 16);
    mac.update(data.data(), 148);
    mac.finish(digest);
    std::uint8_t* const outputs[] = {a, b, c};
    crypto::hkdf<hash::Blake2s>(outputs, 3, key, sizeof key, shared, sizeof shared);
}

TEST(hmacAndCompare)
{
    std::uint8_t key[80], other[80], message[150], out[64];
    crypto::randomBytes(message, sizeof message);
    secret(key);
    secret(other);
    crypto::Hmac<hash::Sha256> mac256(key, sizeof key);
    mac256.update(message, sizeof message);
    mac256.finish(out);
    crypto::Hmac<hash::Sha512> mac512(key, sizeof key);
    mac512.update(message, sizeof message);
    mac512.finish(out);
    bool equal = crypto::equalConstantTime(key, other, sizeof key);
    makePublic(equal);
    makePublic(out);
    CHECK(!equal);
}

TEST(mlkem)
{
    static std::uint8_t publicKey[crypto::kMlkem768PublicBytes], secretKey[crypto::kMlkem768SecretBytes];
    static std::uint8_t cipher[crypto::kMlkem768CipherBytes];
    std::uint8_t seed[crypto::kMlkemSeedBytes], message[crypto::kMlkemMessageBytes], shared[32], other[32];
    secret(seed);
    bool ok = crypto::mlkem768KeyFromSeed(publicKey, secretKey, seed);
    makePublic(ok);
    CHECK(ok);
    // The public key is public, also its copy and its hash in the secret key. The other parts stay secret.
    makePublic(publicKey);
    VALGRIND_MAKE_MEM_DEFINED(secretKey + 1152, crypto::kMlkem768PublicBytes + 32);

    secret(message);
    ok = crypto::mlkem768EncapsulateWith(cipher, shared, publicKey, message);
    makePublic(ok);
    makePublic(cipher);  // the ciphertext goes to the peer
    CHECK(ok);
    ok = crypto::mlkem768Decapsulate(other, secretKey, cipher);
    makePublic(ok);
    // A ciphertext that the key refuses: the time must not tell.
    cipher[5] ^= 1;
    ok = ok && crypto::mlkem768Decapsulate(other, secretKey, cipher);
    makePublic(ok);
    makePublic(shared);
    makePublic(other);
    CHECK(ok);
}

int main() { return tst::runAll("crypt_consttime"); }
