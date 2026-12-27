// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/nacl_box.hpp"

#include <cstring>

#include "crypt_test.hpp"
#include "mini_test.hpp"

using namespace crypt_test;

TEST(goVectors)
{
    // Made with golang.org/x/crypto/nacl/box.
    const Bytes aliceSecret = unhex("77076d0a7318a57d3c16c17251b26645df4c2f92ebc0992ac177fba51db92c2a");
    const Bytes bobPublic = unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const Bytes nonce = unhex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37");
    const Bytes message = unhex(
        "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffce5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f4"
        "1db66cce314adb310e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde048977eb48f59ffd4924ca1c60902e52"
        "f0a089bc76897040e082f937763848645e0705");
    std::uint8_t shared[32];
    CHECK(crypto::boxSharedKey(shared, aliceSecret.data(), bobPublic.data()));
    CHECK_EQ(hex(shared, 32), std::string("168baf85de4313ede688b2aabf410e2fc00a0f2307ff221907434ccc24484a17"));
    Bytes sealed(message.size() + crypto::kBoxOverhead);
    crypto::boxSeal(sealed.data(), message.data(), message.size(), nonce.data(), shared);
    CHECK_EQ(hex(sealed),
             std::string("7d792c182dc1b3b5b6252457ed50d1c5a83a4347c4a0b3303a3820ccf8a5b039b6e5f953a42d01be987fa5320eb0fbf7"
                         "3a76812138c19ab2e9c15335bd344bd1e0d46aac2d4c733f990a5cae01adb894871886cb29c6140c692f5bcfd42a0c3f"
                         "25c61e9c0fb8788718184cbdd2171d86d4ff91bd8483e72037e280e239ad19137d714cff7334409f88f16021f14b094e"
                         "2e17e2"));

    Bytes opened(message.size());
    CHECK(crypto::boxOpen(opened.data(), sealed.data(), sealed.size(), nonce.data(), shared));
    CHECK(opened == message);
    // In place, both ways.
    Bytes buffer(crypto::kBoxOverhead);
    buffer.insert(buffer.end(), message.begin(), message.end());
    crypto::boxSeal(buffer.data(), buffer.data() + 16, message.size(), nonce.data(), shared);
    CHECK(buffer == sealed);

    sealed[20] ^= 1;
    Bytes untouched(message.size(), 0xee);
    CHECK(!crypto::boxOpen(untouched.data(), sealed.data(), sealed.size(), nonce.data(), shared));
    CHECK(untouched == Bytes(message.size(), 0xee));
    CHECK(!crypto::boxOpen(untouched.data(), sealed.data(), 15, nonce.data(), shared));
}

int main() { return tst::runAll("crypt_nacl_box"); }
