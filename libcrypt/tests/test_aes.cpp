// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// AES-CTR against SP 800-38A (F.5.1 and F.5.5) and values of Python's cryptography module for a counter that wraps,
// a carry in the counter and a long stream.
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

int main()
{
    if (!crypto::aesAvailable()) {
        std::printf("[crypt_aes] skipped: the processor has no AES instructions\n");
        return 0;
    }
    return tst::runAll("crypt_aes");
}
