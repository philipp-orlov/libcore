// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// AES-CTR against SP 800-38A (F.5.1 and F.5.5) and values of Python's cryptography module for a counter that wraps,
// a carry in the counter and a long stream. AES-CBC against SP 800-38A (F.2.1 to F.2.6) and a value of OpenSSL for a long
// chain. AES-GCM against the GCM specification and values of the same module.
#include <algorithm>
#include <cstdio>
#include <string>

#include "crypt/aes.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::Bytes;
using crypt_test::hex;
using crypt_test::unhex;

namespace {

const char* kPlain = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                     "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const char* kKey128 = "2b7e151628aed2a6abf7158809cf4f3c";
const char* kKey256 = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
const char* kCounter = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

std::string ctr(const char* key, const char* counter, const Bytes& plain, std::size_t piece = std::size_t(-1))
{
    const Bytes k = unhex(key);
    crypto::AesCtr stream(k.data(), k.size(), unhex(counter).data());
    Bytes out(plain.size());
    for (std::size_t at = 0; at < plain.size(); at += std::min(piece, plain.size() - at))
        stream.crypt(out.data() + at, plain.data() + at, std::min(piece, plain.size() - at));
    return hex(out);
}

}  // namespace

TEST(sp80038a)
{
    const Bytes plain = unhex(kPlain);
    const std::string c128 = "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee";
    const std::string c256 = "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6";
    CHECK_EQ(ctr(kKey128, kCounter, plain), c128);
    CHECK_EQ(ctr(kKey256, kCounter, plain), c256);
    for (std::size_t piece = 1; piece < 40; ++piece) {
        CHECK_EQ(ctr(kKey128, kCounter, plain, piece), c128);
        CHECK_EQ(ctr(kKey256, kCounter, plain, piece), c256);
    }
    // The same call decrypts.
    CHECK_EQ(ctr(kKey256, kCounter, unhex(c256)), std::string(kPlain));
}

TEST(counterCarries)
{
    const Bytes plain = unhex(kPlain), first48(plain.begin(), plain.begin() + 48);
    // From ff..ff the counter wraps to zero.
    CHECK_EQ(ctr(kKey256, "ffffffffffffffffffffffffffffffff", first48),
             std::string("50fd97c3e61abb4873fb78df1e8e77e64b457cd68accda4a89fa236c06bf2605a1dd021ba826fb0a252c6dc9b434030b"));
    // A carry out of the low 32 bits.
    CHECK_EQ(ctr(kKey128, "000000000000000000000000ffffffff", first48),
             std::string("5800f09cbc987473b7dfa6c8f98d7218c9bc21c931ad4173d93a61d060ef9fff452920d5d7926cd5eeabd518f2410660"));
}

TEST(longStream)
{
    Bytes plain(1000);
    for (std::size_t i = 0; i < plain.size(); ++i)
        plain[i] = std::uint8_t(i * 5 + 1);
    const std::string cipher = ctr(kKey256, kCounter, plain, 77);
    CHECK_EQ(cipher.substr(cipher.size() - 64), std::string("32b81698aff1b98c2e526a796a3ac78fe109f8bb89a8abae6489825db7fa9a39"));
}

TEST(cbc)
{
    const Bytes plain = unhex(kPlain), iv = unhex("000102030405060708090a0b0c0d0e0f");
    const struct
    {
        const char *key, *cipher;
    } rows[] = {
        {kKey128, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
                  "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"},
        {kKey256, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
                  "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"},
    };
    for (const auto& row : rows) {
        const Bytes key = unhex(row.key);
        // In pieces of 1 to 4 blocks: each call continues the chain. The last rounds work in place.
        for (std::size_t piece = 16; piece <= 64; piece += 16) {
            crypto::AesCbc encryptor(key.data(), key.size(), iv.data()), decryptor(key.data(), key.size(), iv.data());
            Bytes cipher(plain.size()), opened(plain.size());
            for (std::size_t at = 0; at < plain.size(); at += piece) {
                encryptor.encrypt(cipher.data() + at, plain.data() + at, std::min(piece, plain.size() - at));
                decryptor.decrypt(opened.data() + at, cipher.data() + at, std::min(piece, plain.size() - at));
            }
            CHECK_EQ(hex(cipher), std::string(row.cipher));
            CHECK(opened == plain);
        }
        Bytes data = plain;
        crypto::AesCbc(key.data(), key.size(), iv.data()).encrypt(data.data(), data.data(), data.size());
        CHECK_EQ(hex(data), std::string(row.cipher));
        crypto::AesCbc(key.data(), key.size(), iv.data()).decrypt(data.data(), data.data(), data.size());
        CHECK(data == plain);
    }
    // A long chain.
    Bytes data(1008);
    for (std::size_t i = 0; i < data.size(); ++i)
        data[i] = std::uint8_t(i * 5 + 1);
    const Bytes original = data, key = unhex(kKey256);
    crypto::AesCbc(key.data(), key.size(), iv.data()).encrypt(data.data(), data.data(), data.size());
    CHECK_EQ(hex(data).substr(2 * data.size() - 64), std::string("12f4867c9a949c4e6d6447e3f150dd2d7c431e8ee55568bb74ece93784f274e1"));
    crypto::AesCbc(key.data(), key.size(), iv.data()).decrypt(data.data(), data.data(), data.size());
    CHECK(data == original);
}

TEST(gcm)
{
    // Values of Python's cryptography module (OpenSSL). A row: the key size, the message size, the size of the
    // associated data, the last 16 bytes of the ciphertext, the tag. The bytes of each input follow a rule (below).
    const struct
    {
        std::size_t keyBytes, size, associatedSize;
        const char *cipherEnd, *tag;
    } rows[] = {
        {16, 0, 0, "", "69af7f10ba363cb8185548e394fbb96a"},
        {16, 0, 20, "", "7536becb0562c31e17fbac2ee707d448"},
        {16, 1, 0, "91", "3e73991b88fa1105d0268fcd74a1ed29"},
        {16, 16, 0, "bfc1e58e591f243552495a9d4f039719", "d0be3b67e9f4d9d81c237705881e2527"},
        {16, 17, 5, "fbcf8efd943840e33bace9bbd3acb859", "b194fbf3f19e62e5262c78cec4ad550d"},
        {16, 64, 16, "04025a1bd1eb0ce587fddd1498accffc", "a96ae869d9ad51ce9c2e7ac0dbf9c01b"},
        {16, 100, 33, "2cb5cc921c373e8d641d1db9831431db", "f2edd29238ec82dcb096f6451bd27fc7"},
        {16, 1000, 7, "f25a1783b29f95683e84a4579acaf5e0", "a3d2977cca9d68dda0c5252af26d2e96"},
        {32, 0, 0, "", "4b747ec85df9982ef7013f48b40d9d73"},
        {32, 0, 20, "", "3a3c441a505c3ff8e60d69aa1902c416"},
        {32, 1, 0, "28", "d2d85918968d000ac19b1452badfeed3"},
        {32, 16, 0, "dced531b08c6e725113ebe5b2259a626", "b682ce2bcddce376ff24879ab27faf91"},
        {32, 17, 5, "44418abad45b103aa06079c54b6fa488", "7b835a815ebe75da192e24c4118e3206"},
        {32, 64, 16, "25c06329acdf2a1304abcc724c8e642f", "47782cf1cd27a5d274dcc9628d4848b7"},
        {32, 100, 33, "6cda3db0e1dd3effc1164cfb88dac1f1", "d85e35cbdfdeea83994a1b286e95697d"},
        {32, 1000, 7, "eecc0693f005fe7c708aed5b9ebd3fad", "324753db4629d4e2c17738a3e8722da9"},
    };
    for (const auto& row : rows) {
        Bytes key(row.keyBytes), nonce(12), plain(row.size), associated(row.associatedSize);
        for (std::size_t i = 0; i < key.size(); ++i)
            key[i] = std::uint8_t(i * 7 + row.keyBytes);
        for (std::size_t i = 0; i < nonce.size(); ++i)
            nonce[i] = std::uint8_t(i * 3 + row.size);
        for (std::size_t i = 0; i < plain.size(); ++i)
            plain[i] = std::uint8_t(i * 11 + 1);
        for (std::size_t i = 0; i < associated.size(); ++i)
            associated[i] = std::uint8_t(i * 5 + 2);
        const crypto::AesGcm gcm(key.data(), key.size());
        Bytes cipher(row.size), tag(16);
        gcm.seal(cipher.data(), tag.data(), nonce.data(), associated.data(), associated.size(), plain.data(), plain.size());
        CHECK_EQ(hex(tag), std::string(row.tag));
        const std::size_t tail = std::min<std::size_t>(16, row.size);
        CHECK_EQ(hex(Bytes(cipher.end() - std::ptrdiff_t(tail), cipher.end())), std::string(row.cipherEnd));

        Bytes opened(row.size, 0xee);
        CHECK(gcm.open(opened.data(), nonce.data(), associated.data(), associated.size(), cipher.data(), cipher.size(), tag.data()));
        CHECK(opened == plain);
        // One changed bit in the tag, the ciphertext, the associated data or the nonce: refused, and no output.
        const Bytes untouched(row.size, 0xee);
        for (int part = 0; part < 4; ++part) {
            Bytes t = tag, c = cipher, a = associated, n = nonce;
            Bytes& target = part == 0 ? t : part == 1 ? c : part == 2 ? a : n;
            if (target.empty())
                continue;
            target[target.size() / 2] ^= 0x10;
            opened = untouched;
            CHECK(!gcm.open(opened.data(), n.data(), a.data(), a.size(), c.data(), c.size(), t.data()));
            CHECK(opened == untouched);
        }
    }
}

TEST(gcmSp80038d)
{
    // Test case 4 of the GCM specification (McGrew and Viega): a key of 128 bits, 60 bytes, 20 bytes of associated data.
    const Bytes key = unhex("feffe9928665731c6d6a8f9467308308"), nonce = unhex("cafebabefacedbaddecaf888");
    const Bytes plain = unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    const Bytes associated = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    const crypto::AesGcm gcm(key.data(), key.size());
    Bytes cipher(plain.size()), tag(16);
    gcm.seal(cipher.data(), tag.data(), nonce.data(), associated.data(), associated.size(), plain.data(), plain.size());
    CHECK_EQ(hex(cipher), std::string("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                                      "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"));
    CHECK_EQ(hex(tag), std::string("5bc94fbc3221a5db94fae95ae7121a47"));
}

int main()
{
    if (!crypto::aesAvailable()) {
        std::printf("[crypt_aes] skipped: the processor has no AES instructions\n");
        return 0;
    }
    return tst::runAll("crypt_aes");
}
