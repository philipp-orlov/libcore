// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// ChaCha20, Poly1305 and the AEAD against RFC 8439. The SSH form against values that OpenSSL made from its parts
// (openssl enc -chacha20, openssl mac POLY1305).
#include <algorithm>
#include <cstring>
#include <string>

#include "crypt/chacha.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::Bytes;
using crypt_test::hex;
using crypt_test::unhex;

namespace {

const std::string kSunscreen = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
                               "future, sunscreen would be it.";

Bytes counting(std::size_t size, unsigned first = 0)
{
    Bytes out(size);
    for (std::size_t i = 0; i < size; ++i)
        out[i] = std::uint8_t(first + i);
    return out;
}

}  // namespace

TEST(chachaBlockRfc8439)
{
    // Section 2.3.2.
    const Bytes key = counting(32), nonce = unhex("000000090000004a00000000");
    std::uint8_t block[64] = {};
    crypto::ChaCha20 stream(key.data(), nonce.data(), 1);
    stream.crypt(block, block, 64);
    CHECK_EQ(hex(block, 64), std::string("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                                         "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"));
}

TEST(chachaStreamRfc8439)
{
    // Section 2.4.2, in one call and in pieces of each size.
    const Bytes key = counting(32), nonce = unhex("000000000000004a00000000");
    const std::string expected = "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dab"
                                 "cd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806"
                                 "818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d";
    const auto* plain = reinterpret_cast<const std::uint8_t*>(kSunscreen.data());
    Bytes out(kSunscreen.size());
    crypto::ChaCha20 whole(key.data(), nonce.data(), 1);
    whole.crypt(out.data(), plain, out.size());
    CHECK_EQ(hex(out), expected);
    for (std::size_t piece = 1; piece < 70; ++piece) {
        crypto::ChaCha20 stream(key.data(), nonce.data(), 1);
        for (std::size_t at = 0; at < out.size(); at += piece)
            stream.crypt(out.data() + at, plain + at, std::min(piece, out.size() - at));
        CHECK_EQ(hex(out), expected);
    }
}

TEST(poly1305Rfc8439)
{
    // Section 2.5.2, in one call and in pieces.
    const Bytes key = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    const std::string message = "Cryptographic Forum Research Group";
    for (std::size_t piece = 1; piece <= message.size(); ++piece) {
        crypto::Poly1305 mac(key.data());
        for (std::size_t at = 0; at < message.size(); at += piece)
            mac.update(message.data() + at, std::min(piece, message.size() - at));
        std::uint8_t tag[16];
        mac.finish(tag);
        CHECK_EQ(hex(tag, 16), std::string("a8061dc1305136c6c22b8baf0c0127a9"));
    }
}

TEST(poly1305Reduction)
{
    // RFC 8439, appendix A.3, vectors 5 to 7: sums that reach 2^130 - 5 and 2^130.
    struct Row
    {
        const char *r, *message, *tag;
    };
    const Row rows[] = {
        {"02000000000000000000000000000000", "ffffffffffffffffffffffffffffffff", "03000000000000000000000000000000"},
        {"02000000000000000000000000000000ffffffffffffffffffffffffffffffff", "02000000000000000000000000000000",
         "03000000000000000000000000000000"},
        {"01000000000000000000000000000000",
         "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000",
         "05000000000000000000000000000000"},
    };
    for (const Row& row : rows) {
        Bytes key = unhex(row.r);
        key.resize(32);
        const Bytes message = unhex(row.message);
        crypto::Poly1305 mac(key.data());
        mac.update(message.data(), message.size());
        std::uint8_t tag[16];
        mac.finish(tag);
        CHECK_EQ(hex(tag, 16), std::string(row.tag));
    }
}

TEST(aeadRfc8439)
{
    // Section 2.8.2.
    const Bytes key = counting(32, 0x80), nonce = unhex("070000004041424344454647");
    const Bytes associated = unhex("50515253c0c1c2c3c4c5c6c7");
    const std::string expected = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69"
                                 "da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad67594"
                                 "5585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116";
    const auto* plain = reinterpret_cast<const std::uint8_t*>(kSunscreen.data());
    Bytes cipher(kSunscreen.size()), back(kSunscreen.size());
    std::uint8_t tag[16];
    crypto::chachaPolySeal(cipher.data(), tag, key.data(), nonce.data(), associated.data(), associated.size(), plain,
                          cipher.size());
    CHECK_EQ(hex(cipher), expected);
    CHECK_EQ(hex(tag, 16), std::string("1ae10b594f09e26a7e902ecbd0600691"));
    CHECK(crypto::chachaPolyOpen(back.data(), key.data(), nonce.data(), associated.data(), associated.size(),
                                cipher.data(), cipher.size(), tag));
    CHECK(std::memcmp(back.data(), plain, back.size()) == 0);

    // A changed tag, ciphertext or associated byte fails, and the output stays as it was.
    Bytes untouched(kSunscreen.size(), 0xee);
    tag[3] ^= 0x10;
    CHECK(!crypto::chachaPolyOpen(untouched.data(), key.data(), nonce.data(), associated.data(), associated.size(),
                                 cipher.data(), cipher.size(), tag));
    tag[3] ^= 0x10;
    cipher[7] ^= 1;
    CHECK(!crypto::chachaPolyOpen(untouched.data(), key.data(), nonce.data(), associated.data(), associated.size(),
                                 cipher.data(), cipher.size(), tag));
    cipher[7] ^= 1;
    CHECK(!crypto::chachaPolyOpen(untouched.data(), key.data(), nonce.data(), associated.data(), associated.size() - 1,
                                 cipher.data(), cipher.size(), tag));
    CHECK(untouched == Bytes(kSunscreen.size(), 0xee));
}

TEST(aeadEverySize)
{
    // The wide code against the block at a time code: ChaCha20 fed 7 bytes at a time never takes a wide path, and
    // Poly1305 fed 48 bytes at a time neither.
    const Bytes key = counting(32, 0x21), nonce = counting(12, 0x90), associated = counting(13, 1);
    for (std::size_t size = 0; size < 2600; size = size < 700 ? size + 1 : size + 37) {
        Bytes plain = counting(size, 3), cipher(size + 1, 0xaa), expected(size), back(size);
        for (std::size_t i = 0; i < size; ++i)
            plain[i] = std::uint8_t(plain[i] * 7 + (i >> 8));
        std::uint8_t tag[16], expectedTag[16], polyKey[64] = {};
        crypto::chachaPolySeal(cipher.data(), tag, key.data(), nonce.data(), associated.data(), associated.size(),
                              plain.data(), size);
        CHECK_EQ(int(cipher[size]), 0xaa);
        crypto::ChaCha20 first(key.data(), nonce.data(), 0), body(key.data(), nonce.data(), 1);
        first.crypt(polyKey, polyKey, 64);
        for (std::size_t at = 0; at < size; at += 7)
            body.crypt(expected.data() + at, plain.data() + at, std::min<std::size_t>(7, size - at));
        CHECK(std::equal(expected.begin(), expected.end(), cipher.begin()));
        Bytes maced = associated;
        maced.resize(16);
        maced.insert(maced.end(), expected.begin(), expected.end());
        maced.resize((maced.size() + 15) / 16 * 16);
        for (std::uint64_t length : {std::uint64_t(associated.size()), std::uint64_t(size)})
            for (int i = 0; i < 8; ++i)
                maced.push_back(std::uint8_t(length >> (8 * i)));
        crypto::Poly1305 mac(polyKey);
        for (std::size_t at = 0; at < maced.size(); at += 48)
            mac.update(maced.data() + at, std::min<std::size_t>(48, maced.size() - at));
        mac.finish(expectedTag);
        CHECK_EQ(hex(tag, 16), hex(expectedTag, 16));
        CHECK(crypto::chachaPolyOpen(back.data(), key.data(), nonce.data(), associated.data(), associated.size(),
                                    cipher.data(), size, tag));
        CHECK(back == plain);
    }
}

TEST(poly1305WideCarries)
{
    // All ones in r and in the message: the largest limbs the wide code can meet.
    const Bytes key(32, 0xff);
    for (std::size_t size : {std::size_t(192), std::size_t(512), std::size_t(4096), std::size_t(65536)}) {
        const Bytes message(size, 0xff);
        std::uint8_t wide[16], narrow[16];
        crypto::Poly1305 a(key.data()), b(key.data());
        a.update(message.data(), size);
        a.finish(wide);
        for (std::size_t at = 0; at < size; at += 16)
            b.update(message.data() + at, 16);
        b.finish(narrow);
        CHECK_EQ(hex(wide, 16), hex(narrow, 16));
    }
}

TEST(chachaCounterCarry)
{
    // The 64-bit counter passes 2^32 inside a wide group.
    const Bytes key = counting(32, 5), nonce = counting(8, 9);
    Bytes a(4096), b(4096);
    crypto::ChaCha20 wide = crypto::ChaCha20::withNonce8(key.data(), nonce.data(), 0xfffffff5u);
    crypto::ChaCha20 narrow = crypto::ChaCha20::withNonce8(key.data(), nonce.data(), 0xfffffff5u);
    wide.crypt(a.data(), a.data(), a.size());
    for (std::size_t at = 0; at < b.size(); at += 64)
        narrow.crypt(b.data() + at, b.data() + at, 64);
    CHECK(a == b);
}

TEST(xchachaDraft)
{
    // draft-irtf-cfrg-xchacha-03, appendix A.3.1.
    const Bytes key = counting(32, 0x80), nonce = counting(24, 0x40);
    const Bytes associated = unhex("50515253c0c1c2c3c4c5c6c7");
    const auto* plain = reinterpret_cast<const std::uint8_t*>(kSunscreen.data());
    Bytes cipher(kSunscreen.size()), back(kSunscreen.size());
    std::uint8_t tag[16];
    crypto::xchachaPolySeal(cipher.data(), tag, key.data(), nonce.data(), associated.data(), associated.size(), plain,
                           cipher.size());
    CHECK_EQ(hex(cipher.data(), 16), std::string("bd6d179d3e83d43b9576579493c0e939"));
    CHECK_EQ(hex(tag, 16), std::string("c0875924c1c7987947deafd8780acf49"));
    CHECK(crypto::xchachaPolyOpen(back.data(), key.data(), nonce.data(), associated.data(), associated.size(),
                                 cipher.data(), cipher.size(), tag));
    CHECK(std::memcmp(back.data(), plain, back.size()) == 0);
}

TEST(sshForm)
{
    // Key 00..3f, sequence number 0x05060708, a body of 100 bytes (i * 7 + 3).
    const Bytes key = counting(64);
    const std::uint32_t sequence = 0x05060708u;
    Bytes packet = {0, 0, 0, 100};
    for (unsigned i = 0; i < 100; ++i)
        packet.push_back(std::uint8_t(i * 7 + 3));
    const Bytes plain = packet;
    packet.resize(104 + 16);

    const crypto::SshChaChaPoly cipher(key.data());
    cipher.seal(packet.data(), packet.data(), 104, sequence);
    CHECK_EQ(hex(packet.data(), 104), std::string("b985fa942135a499e491b4f477492a30b2f027ac569a21e43726b521ee82db930ca3db3b4999a3128522e37cecf77231"
                                              "be99c2ccb8e4793941736226deb376a9f427c5dcf4327889b8751fcb6085cdc377ac9efaea698b4bd9530556d91bd2b4"
                                              "fbefaa23c45ff795"));
    CHECK_EQ(hex(packet.data() + 104, 16), std::string("50092b39d350e6664b825761d407cbd0"));

    std::uint8_t length[4];
    cipher.cryptLength(length, packet.data(), sequence);
    CHECK_EQ(hex(length, 4), std::string("00000064"));

    Bytes back(104, 0xee);
    packet[50] ^= 1;
    CHECK(!cipher.open(back.data(), packet.data(), 104, sequence));
    packet[50] ^= 1;
    CHECK(!cipher.open(back.data(), packet.data(), 104, sequence + 1));
    CHECK(back == Bytes(104, 0xee));
    CHECK(cipher.open(back.data(), packet.data(), 104, sequence));
    CHECK(back == plain);
}

// A call with much data makes some blocks at one time. The result must be the same as with one block at one time,
// also when the low word of the counter goes to 0.
TEST(chachaManyBlocks)
{
    const Bytes key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const Bytes nonce = unhex("0001020304050607");
    Bytes plain(3000);
    for (std::size_t i = 0; i < plain.size(); ++i)
        plain[i] = std::uint8_t(i * 7 + i / 256);
    for (const std::uint64_t counter : {std::uint64_t(0), std::uint64_t(0xfffffff9), std::uint64_t(0xfffffffe), std::uint64_t(0x1ffffffff)}) {
        Bytes slow(plain.size());
        crypto::ChaCha20 one = crypto::ChaCha20::withNonce8(key.data(), nonce.data(), counter);
        for (std::size_t at = 0; at < plain.size(); at += 64)
            one.crypt(slow.data() + at, plain.data() + at, std::min<std::size_t>(64, plain.size() - at));
        for (const std::size_t first : {std::size_t(0), std::size_t(1), std::size_t(64), std::size_t(100)}) {
            for (const std::size_t size : {std::size_t(511), std::size_t(512), std::size_t(513), std::size_t(1024), std::size_t(2999), std::size_t(3000)}) {
                Bytes fast(size);
                crypto::ChaCha20 many = crypto::ChaCha20::withNonce8(key.data(), nonce.data(), counter);
                many.crypt(fast.data(), plain.data(), first);
                many.crypt(fast.data() + first, plain.data() + first, size - first);
                CHECK(fast == Bytes(slow.begin(), slow.begin() + std::ptrdiff_t(size)));
            }
        }
    }
}

int main() { return tst::runAll("crypt_chacha"); }
