// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Runs the Wycheproof test vectors (C2SP/wycheproof, testvectors_v1) from the directory in argv[1].
// tools/fetch_wycheproof.sh downloads them. A "valid" vector must pass, an "invalid" vector must fail, and an
// "acceptable" vector can do one or the other; when it passes, its result must be the one of the file.
#include <cstdio>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>

#include "crypt/aes.hpp"
#include "crypt/chacha.hpp"
#include "crypt/ed25519.hpp"
#include "crypt/hmac.hpp"
#include "crypt/p256.hpp"
#include "crypt/rsa.hpp"
#include "crypt/x25519.hpp"
#include "crypt_test.hpp"
#include "hash/digests.hpp"
#include "json/json.hpp"

using crypt_test::Bytes;
using crypt_test::unhex;
using json::Json;

namespace {

int failures = 0;
/// A test sets this for a vector with parameters that the library does not have (a key size, for example).
bool notInLibrary = false;

Bytes field(const Json& object, const char* name) { return unhex(object.find(name)->asString()); }

/// Calls `run` for each test of each group of `file`. `run` returns whether the vector passed in the library, and
/// sets `wrong` when a value that passed differs from the file.
void runFile(const std::string& directory, const char* file,
             const std::function<bool(const Json& group, const Json& test, bool& wrong)>& run)
{
    std::ifstream in(directory + "/" + file, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    Json root;
    std::string error;
    if (!in || !Json::parse(text, root, error)) {
        std::fprintf(stderr, "%s: cannot read (%s)\n", file, error.c_str());
        ++failures;
        return;
    }
    int count = 0, accepted = 0, acceptable = 0, skipped = 0;
    const int before = failures;
    for (const Json& group : root.find("testGroups")->asArray()) {
        for (const Json& test : group.find("tests")->asArray()) {
            const std::string& result = test.find("result")->asString();
            bool wrong = false;
            notInLibrary = false;
            const bool passed = run(group, test, wrong);
            if (notInLibrary) {
                ++skipped;
                continue;
            }
            ++count;
            if (result == "acceptable") {
                ++acceptable;
                accepted += passed;
            }
            if (wrong || (result == "valid" && !passed) || (result == "invalid" && passed)) {
                std::fprintf(stderr, "%s: tcId %lld (%s, %s): %s\n", file, test.find("tcId")->asInt(), result.c_str(),
                             test.find("comment")->asString().c_str(), wrong ? "wrong value" : passed ? "passed" : "failed");
                ++failures;
            }
        }
    }
    std::printf("[crypt_wycheproof] %s %s: %d vectors, %d of %d acceptable vectors passed, %d not for this library\n",
                failures == before ? "ok  " : "FAIL", file, count, accepted, acceptable, skipped);
}

template <class Digest>
void runHmac(const std::string& directory, const char* file)
{
    runFile(directory, file, [](const Json& group, const Json& test, bool&) {
        const Bytes key = field(test, "key"), message = field(test, "msg"), tag = field(test, "tag");
        const std::size_t tagBytes = std::size_t(group.find("tagSize")->asInt() / 8);
        std::uint8_t out[64];
        crypto::Hmac<Digest> mac(key.data(), key.size());
        mac.update(message.data(), message.size());
        mac.finish(out);
        return tag.size() == tagBytes && crypto::equalConstantTime(out, tag.data(), tagBytes);
    });
}

}  // namespace

/// Reads the two numbers of an ECDSA signature in DER: SEQUENCE { INTEGER r, INTEGER s }. Strict: each length in its
/// shortest form, each number positive and in its shortest form, and no byte after the sequence.
bool readDerSignature(const Bytes& der, Bytes& r, Bytes& s)
{
    std::size_t at = 0;
    const auto length = [&](std::size_t& out) {
        if (at >= der.size())
            return false;
        out = der[at++];
        if (out == 0x81) {
            if (at >= der.size() || der[at] < 0x80)
                return false;
            out = der[at++];
        } else if (out >= 0x80) {
            return false;
        }
        return out <= der.size() - at;
    };
    const auto integer = [&](Bytes& out) {
        std::size_t size = 0;
        if (at >= der.size() || der[at++] != 0x02 || !length(size) || size == 0)
            return false;
        out.assign(der.begin() + std::ptrdiff_t(at), der.begin() + std::ptrdiff_t(at + size));
        at += size;
        if (out[0] & 0x80)
            return false;
        return !(size > 1 && out[0] == 0 && !(out[1] & 0x80));
    };
    std::size_t size = 0;
    if (der.empty() || der[at++] != 0x30 || !length(size) || size != der.size() - at)
        return false;
    return integer(r) && integer(s) && at == der.size();
}

void runRsa(const std::string& directory, const char* file, crypto::RsaDigest digest)
{
    runFile(directory, file, [digest](const Json& group, const Json& test, bool&) {
        const Json& key = *group.find("publicKey");
        const Bytes modulus = field(key, "modulus"), exponent = field(key, "publicExponent");
        const Bytes message = field(test, "msg"), signature = field(test, "sig");
        return crypto::rsaVerify(modulus.data(), modulus.size(), exponent.data(), exponent.size(), digest,
                                 message.data(), message.size(), signature.data(), signature.size());
    });
}

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <directory of the Wycheproof files>\n", argv[0]);
        return 2;
    }
    const std::string directory = argv[1];

    runFile(directory, "x25519_test.json", [](const Json&, const Json& test, bool& wrong) {
        const Bytes publicKey = field(test, "public"), privateKey = field(test, "private"), shared = field(test, "shared");
        if (publicKey.size() != 32 || privateKey.size() != 32)
            return false;
        std::uint8_t out[32];
        const bool passed = crypto::x25519(out, privateKey.data(), publicKey.data());
        // A low-order point gives the all-zero secret: the function fails, and the bytes must still be right.
        wrong = shared != Bytes(out, out + 32);
        return passed;
    });

    runFile(directory, "ed25519_test.json", [](const Json& group, const Json& test, bool&) {
        const Bytes publicKey = field(*group.find("publicKey"), "pk"), message = field(test, "msg");
        const Bytes signature = field(test, "sig");
        return publicKey.size() == 32 && signature.size() == 64 &&
               crypto::ed25519Verify(publicKey.data(), message.data(), message.size(), signature.data());
    });

    if (crypto::aesAvailable()) {
        runFile(directory, "aes_gcm_test.json", [](const Json&, const Json& test, bool& wrong) {
            const Bytes key = field(test, "key"), nonce = field(test, "iv"), associated = field(test, "aad");
            const Bytes message = field(test, "msg"), cipher = field(test, "ct"), tag = field(test, "tag");
            // The library has keys of 128 and 256 bits, a nonce of 96 bits and a tag of 128 bits: SSH uses no other.
            if ((key.size() != 16 && key.size() != 32) || nonce.size() != 12 || tag.size() != 16) {
                notInLibrary = true;
                return false;
            }
            const crypto::AesGcm gcm(key.data(), key.size());
            Bytes plain(cipher.size());
            if (!gcm.open(plain.data(), nonce.data(), associated.data(), associated.size(), cipher.data(), cipher.size(), tag.data()))
                return false;
            Bytes sealed(message.size()), sealedTag(16);
            gcm.seal(sealed.data(), sealedTag.data(), nonce.data(), associated.data(), associated.size(), message.data(), message.size());
            wrong = plain != message || sealed != cipher || sealedTag != tag;
            return true;
        });
    }
    runFile(directory, "ecdsa_secp256r1_sha256_test.json", [](const Json& group, const Json& test, bool&) {
        const Bytes publicKey = field(*group.find("publicKey"), "uncompressed"), message = field(test, "msg");
        Bytes r, s;
        return publicKey.size() == 65 && readDerSignature(field(test, "sig"), r, s) &&
               crypto::p256Verify(publicKey.data(), message.data(), message.size(), r.data(), r.size(), s.data(), s.size());
    });
    runFile(directory, "ecdsa_secp256r1_sha256_p1363_test.json", [](const Json& group, const Json& test, bool&) {
        const Bytes publicKey = field(*group.find("publicKey"), "uncompressed"), message = field(test, "msg");
        const Bytes signature = field(test, "sig");
        return publicKey.size() == 65 && signature.size() == 64 &&
               crypto::p256Verify(publicKey.data(), message.data(), message.size(), signature.data(), 32,
                                  signature.data() + 32, 32);
    });
    for (const char* bits : {"2048", "3072", "4096", "8192"}) {
        runRsa(directory, ("rsa_signature_" + std::string(bits) + "_sha256_test.json").c_str(), crypto::RsaDigest::Sha256);
        runRsa(directory, ("rsa_signature_" + std::string(bits) + "_sha512_test.json").c_str(), crypto::RsaDigest::Sha512);
    }
    runFile(directory, "chacha20_poly1305_test.json", [](const Json&, const Json& test, bool& wrong) {
        const Bytes key = field(test, "key"), nonce = field(test, "iv"), associated = field(test, "aad");
        const Bytes message = field(test, "msg"), cipher = field(test, "ct"), tag = field(test, "tag");
        if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16)
            return false;
        Bytes out(cipher.size() + 1);
        if (!crypto::chachaPolyOpen(out.data(), key.data(), nonce.data(), associated.data(), associated.size(),
                                   cipher.data(), cipher.size(), tag.data()))
            return false;
        out.pop_back();
        std::uint8_t sealedTag[16];
        Bytes sealed(message.size() + 1);
        crypto::chachaPolySeal(sealed.data(), sealedTag, key.data(), nonce.data(), associated.data(), associated.size(),
                              message.data(), message.size());
        sealed.pop_back();
        wrong = out != message || sealed != cipher || Bytes(sealedTag, sealedTag + 16) != tag;
        return true;
    });

    runHmac<hash::Sha1>(directory, "hmac_sha1_test.json");
    runHmac<hash::Sha256>(directory, "hmac_sha256_test.json");
    runHmac<hash::Sha512>(directory, "hmac_sha512_test.json");
    return failures == 0 ? 0 : 1;
}
