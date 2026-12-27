// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Runs the Wycheproof test vectors (C2SP/wycheproof, testvectors_v1) from the directory in argv[1], and the ML-KEM
// vectors of the NIST ACVP server (usnistgov/ACVP-Server) from the same directory.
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
#include "crypt/hkdf.hpp"
#include "crypt/hmac.hpp"
#include "crypt/mlkem.hpp"
#include "crypt/p256.hpp"
#include "crypt/p384.hpp"
#include "crypt/p521.hpp"
#include "crypt/rsa.hpp"
#include "crypt/x25519.hpp"
#include "crypt_test.hpp"
#include "hash/digests.hpp"
#include "../src/chacha_x86.hpp"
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

template <class Seal, class Open>
void runAead(const std::string& directory, const char* file, std::size_t nonceBytes, Seal seal, Open open)
{
    runFile(directory, file, [&](const Json&, const Json& test, bool& wrong) {
        const Bytes key = field(test, "key"), nonce = field(test, "iv"), associated = field(test, "aad");
        const Bytes message = field(test, "msg"), cipher = field(test, "ct"), tag = field(test, "tag");
        if (key.size() != 32 || nonce.size() != nonceBytes || tag.size() != 16)
            return false;
        Bytes out(cipher.size() + 1);
        if (!open(out.data(), key.data(), nonce.data(), associated.data(), associated.size(), cipher.data(), cipher.size(), tag.data()))
            return false;
        out.pop_back();
        std::uint8_t sealedTag[16];
        Bytes sealed(message.size() + 1);
        seal(sealed.data(), sealedTag, key.data(), nonce.data(), associated.data(), associated.size(), message.data(), message.size());
        sealed.pop_back();
        wrong = out != message || sealed != cipher || Bytes(sealedTag, sealedTag + 16) != tag;
        return true;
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

/// The Wycheproof files of ML-KEM-768. A file has groups for other parameter sets too.
void runMlkem(const std::string& directory)
{
    using namespace crypto;
    const auto is768 = [](const Json& group) {
        notInLibrary = group.find("parameterSet")->asString() != "ML-KEM-768";
        return !notInLibrary;
    };
    runFile(directory, "mlkem_768_keygen_seed_test.json", [&](const Json& group, const Json& test, bool& wrong) {
        const Bytes seed = field(test, "seed");
        if (!is768(group) || seed.size() != kMlkemSeedBytes)
            return false;
        Bytes publicKey(kMlkem768PublicBytes), secretKey(kMlkem768SecretBytes);
        if (!mlkem768KeyFromSeed(publicKey.data(), secretKey.data(), seed.data()))
            return false;
        wrong = publicKey != field(test, "ek") || secretKey != field(test, "dk");
        return true;
    });
    runFile(directory, "mlkem_768_encaps_test.json", [&](const Json& group, const Json& test, bool& wrong) {
        const Bytes publicKey = field(test, "ek"), message = field(test, "m");
        if (!is768(group) || publicKey.size() != kMlkem768PublicBytes || message.size() != kMlkemMessageBytes)
            return false;
        Bytes cipher(kMlkem768CipherBytes), shared(kMlkemSharedBytes);
        if (!mlkem768EncapsulateWith(cipher.data(), shared.data(), publicKey.data(), message.data()))
            return false;
        wrong = cipher != field(test, "c") || shared != field(test, "K");
        return true;
    });
    // The key from a seed, then the decapsulation of the ciphertext.
    runFile(directory, "mlkem_768_test.json", [&](const Json& group, const Json& test, bool& wrong) {
        const Bytes seed = field(test, "seed"), cipher = field(test, "c");
        if (!is768(group) || seed.size() != kMlkemSeedBytes || cipher.size() != kMlkem768CipherBytes)
            return false;
        Bytes publicKey(kMlkem768PublicBytes), secretKey(kMlkem768SecretBytes), shared(kMlkemSharedBytes);
        if (!mlkem768KeyFromSeed(publicKey.data(), secretKey.data(), seed.data()) ||
            !mlkem768Decapsulate(shared.data(), secretKey.data(), cipher.data()))
            return false;
        wrong = publicKey != field(test, "ek") || shared != field(test, "K");
        return true;
    });
    // A decapsulation key as bytes: the length check is here, the hash check is in the library.
    runFile(directory, "mlkem_768_semi_expanded_decaps_test.json", [&](const Json& group, const Json& test, bool& wrong) {
        const Bytes secretKey = field(test, "dk"), cipher = field(test, "c");
        if (!is768(group) || secretKey.size() != kMlkem768SecretBytes || cipher.size() != kMlkem768CipherBytes)
            return false;
        Bytes shared(kMlkemSharedBytes);
        if (!mlkem768Decapsulate(shared.data(), secretKey.data(), cipher.data()))
            return false;
        wrong = shared != field(test, "K");
        return true;
    });
}

/// The ML-KEM-768 groups of the ACVP files for FIPS 203 (internalProjection.json of ML-KEM-keyGen-FIPS203 and of
/// ML-KEM-encapDecap-FIPS203). Each value of a file must be the value of the library.
void runAcvpMlkem(const std::string& directory)
{
    using namespace crypto;
    for (const char* file : {"acvp_mlkem_keygen.json", "acvp_mlkem_encapdecap.json"}) {
        std::ifstream in(directory + "/" + file, std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        Json root;
        std::string error;
        if (!in || !Json::parse(text, root, error)) {
            std::fprintf(stderr, "%s: cannot read (%s)\n", file, error.c_str());
            ++failures;
            continue;
        }
        int count = 0;
        const int before = failures;
        for (const Json& group : root.find("testGroups")->asArray()) {
            if (group.find("parameterSet")->asString() != "ML-KEM-768")
                continue;
            const Json* function = group.find("function");
            const std::string kind = function ? function->asString() : "keyGen";
            for (const Json& test : group.find("tests")->asArray()) {
                Bytes publicKey(kMlkem768PublicBytes), secretKey(kMlkem768SecretBytes), cipher(kMlkem768CipherBytes);
                Bytes shared(kMlkemSharedBytes);
                bool good = false;
                if (kind == "keyGen") {
                    Bytes seed = field(test, "d");
                    const Bytes z = field(test, "z");
                    seed.insert(seed.end(), z.begin(), z.end());
                    good = mlkem768KeyFromSeed(publicKey.data(), secretKey.data(), seed.data()) &&
                           publicKey == field(test, "ek") && secretKey == field(test, "dk");
                } else if (kind == "encapsulation") {
                    good = mlkem768EncapsulateWith(cipher.data(), shared.data(), field(test, "ek").data(), field(test, "m").data()) &&
                           cipher == field(test, "c") && shared == field(test, "k");
                } else if (kind == "decapsulation") {
                    // Also for a modified ciphertext: the file has the secret of the implicit rejection.
                    good = mlkem768Decapsulate(shared.data(), field(test, "dk").data(), field(test, "c").data()) &&
                           shared == field(test, "k");
                } else if (kind == "encapsulationKeyCheck") {
                    const Bytes key = field(test, "ek");
                    const Bytes message(kMlkemMessageBytes, 1);
                    const bool passed = key.size() == kMlkem768PublicBytes &&
                                        mlkem768EncapsulateWith(cipher.data(), shared.data(), key.data(), message.data());
                    good = passed == test.find("testPassed")->asBool();
                } else if (kind == "decapsulationKeyCheck") {
                    const Bytes key = field(test, "dk");
                    const bool passed = key.size() == kMlkem768SecretBytes &&
                                        mlkem768Decapsulate(shared.data(), key.data(), cipher.data());
                    good = passed == test.find("testPassed")->asBool();
                } else {
                    continue;
                }
                ++count;
                if (!good) {
                    std::fprintf(stderr, "%s: tcId %lld (%s) failed\n", file, test.find("tcId")->asInt(), kind.c_str());
                    ++failures;
                }
            }
        }
        std::printf("[crypt_wycheproof] %s %s: %d vectors\n", failures == before ? "ok  " : "FAIL", file, count);
    }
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
    using Verify = bool (*)(const std::uint8_t*, const void*, std::size_t, const std::uint8_t*, std::size_t, const std::uint8_t*,
                            std::size_t) noexcept;
    struct Curve
    {
        const char* name;
        std::size_t bytes;
        Verify verify;
    };
    for (const Curve& curve : {Curve{"secp384r1_sha384", 48, crypto::p384Verify}, Curve{"secp521r1_sha512", 66, crypto::p521Verify}}) {
        runFile(directory, ("ecdsa_" + std::string(curve.name) + "_test.json").c_str(), [curve](const Json& group, const Json& test, bool&) {
            const Bytes publicKey = field(*group.find("publicKey"), "uncompressed"), message = field(test, "msg");
            Bytes r, s;
            return publicKey.size() == 2 * curve.bytes + 1 && readDerSignature(field(test, "sig"), r, s) &&
                   curve.verify(publicKey.data(), message.data(), message.size(), r.data(), r.size(), s.data(), s.size());
        });
        runFile(directory, ("ecdsa_" + std::string(curve.name) + "_p1363_test.json").c_str(), [curve](const Json& group, const Json& test, bool&) {
            const Bytes publicKey = field(*group.find("publicKey"), "uncompressed"), message = field(test, "msg");
            const Bytes signature = field(test, "sig");
            return publicKey.size() == 2 * curve.bytes + 1 && signature.size() == 2 * curve.bytes &&
                   curve.verify(publicKey.data(), message.data(), message.size(), signature.data(), curve.bytes,
                                signature.data() + curve.bytes, curve.bytes);
        });
    }
    for (const char* bits : {"2048", "3072", "4096", "8192"}) {
        runRsa(directory, ("rsa_signature_" + std::string(bits) + "_sha256_test.json").c_str(), crypto::RsaDigest::Sha256);
        runRsa(directory, ("rsa_signature_" + std::string(bits) + "_sha512_test.json").c_str(), crypto::RsaDigest::Sha512);
    }
#ifdef CRYPT_X86_WIDE
    using crypto::detail::WideLevel;
    for (const WideLevel level : {WideLevel::None, WideLevel::Avx2, WideLevel::Avx512}) {
        crypto::detail::limitWideLevel(level);
        std::printf("[crypt_wycheproof] vector code: %s\n",
                    crypto::detail::wideLevel() == WideLevel::None ? "none" : crypto::detail::wideLevel() == WideLevel::Avx2 ? "AVX2" : "AVX-512");
        runAead(directory, "chacha20_poly1305_test.json", 12, crypto::chachaPolySeal, crypto::chachaPolyOpen);
        runAead(directory, "xchacha20_poly1305_test.json", 24, crypto::xchachaPolySeal, crypto::xchachaPolyOpen);
    }
#else
    runAead(directory, "chacha20_poly1305_test.json", 12, crypto::chachaPolySeal, crypto::chachaPolyOpen);
    runAead(directory, "xchacha20_poly1305_test.json", 24, crypto::xchachaPolySeal, crypto::xchachaPolyOpen);
#endif
    runFile(directory, "hkdf_sha256_test.json", [](const Json&, const Json& test, bool& wrong) {
        const Bytes input = field(test, "ikm"), salt = field(test, "salt"), info = field(test, "info"), expected = field(test, "okm");
        if (test.find("size")->asInt() > 255 * 32)
            return false;
        std::vector<std::uint8_t> out((expected.size() + 31) / 32 * 32);
        std::vector<std::uint8_t*> outputs;
        for (std::size_t at = 0; at < out.size(); at += 32)
            outputs.push_back(out.data() + at);
        crypto::hkdf<hash::Sha256>(outputs.data(), outputs.size(), salt.data(), salt.size(), input.data(), input.size(), info.data(), info.size());
        wrong = !std::equal(expected.begin(), expected.end(), out.begin());
        return true;
    });

    runMlkem(directory);
    runAcvpMlkem(directory);

    runHmac<hash::Sha1>(directory, "hmac_sha1_test.json");
    runHmac<hash::Sha256>(directory, "hmac_sha256_test.json");
    runHmac<hash::Sha512>(directory, "hmac_sha512_test.json");
    return failures == 0 ? 0 : 1;
}
